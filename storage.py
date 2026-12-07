"""Persistent media storage abstraction.

Use STORAGE_BACKEND=local with a mounted persistent volume, or STORAGE_BACKEND=s3
with an S3-compatible bucket (AWS S3, Cloudflare R2, etc.). Database photo_filename
values remain stable object names, so application routes do not depend on provider paths.
"""
from contextlib import contextmanager
from io import BytesIO
import os
import re
import mimetypes
import shutil
import tempfile

import config


_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$")


def _validate_name(filename):
    if not filename or not _SAFE_NAME.fullmatch(filename) or filename in (".", ".."):
        raise ValueError("Invalid stored filename")
    return filename


class LocalStorage:
    is_remote = False

    def __init__(self):
        self.uploads_root = os.path.realpath(config.UPLOADS_DIR)
        self.qr_root = os.path.realpath(config.QR_DIR)
        os.makedirs(self.uploads_root, exist_ok=True)
        os.makedirs(self.qr_root, exist_ok=True)

    def _path(self, root, filename):
        filename = _validate_name(filename)
        path = os.path.realpath(os.path.join(root, filename))
        if os.path.commonpath([root, path]) != root:
            raise ValueError("Storage path escapes configured root")
        return path

    def save_upload_path(self, source_path, filename):
        destination = self._path(self.uploads_root, filename)
        fd, temporary = tempfile.mkstemp(prefix=".marksmart-upload-", dir=self.uploads_root)
        os.close(fd)
        try:
            shutil.copyfile(source_path, temporary)
            os.replace(temporary, destination)
        finally:
            if os.path.exists(temporary):
                os.remove(temporary)
        return filename

    def save_qr_image(self, image, filename):
        destination = self._path(self.qr_root, filename)
        fd, temporary = tempfile.mkstemp(prefix=".marksmart-qr-", suffix=".png", dir=self.qr_root)
        os.close(fd)
        try:
            image.save(temporary, format="PNG")
            os.replace(temporary, destination)
        finally:
            if os.path.exists(temporary):
                os.remove(temporary)
        return filename

    def upload_path(self, filename):
        return self._path(self.uploads_root, filename)

    def qr_path(self, filename):
        return self._path(self.qr_root, filename)

    def delete_upload(self, filename):
        path = self.upload_path(filename)
        if os.path.isfile(path):
            os.remove(path)

    def delete_qr(self, filename):
        path = self.qr_path(filename)
        if os.path.isfile(path):
            os.remove(path)

    def backup_media(self, destination):
        os.makedirs(destination, exist_ok=True)
        for label, root in (("uploads", self.uploads_root), ("qr_codes", self.qr_root)):
            target = os.path.join(destination, label)
            if os.path.isdir(root):
                shutil.copytree(root, target, dirs_exist_ok=True)


class S3Storage:
    is_remote = True

    def __init__(self):
        if not config.S3_BUCKET:
            raise RuntimeError("S3_BUCKET is required when STORAGE_BACKEND=s3")
        import boto3
        kwargs = {"region_name": config.S3_REGION}
        if config.S3_ENDPOINT_URL:
            kwargs["endpoint_url"] = config.S3_ENDPOINT_URL
        if config.S3_ACCESS_KEY_ID and config.S3_SECRET_ACCESS_KEY:
            kwargs["aws_access_key_id"] = config.S3_ACCESS_KEY_ID
            kwargs["aws_secret_access_key"] = config.S3_SECRET_ACCESS_KEY
        self.client = boto3.client("s3", **kwargs)
        self.bucket = config.S3_BUCKET

    def _key(self, namespace, filename):
        return namespace + "/" + _validate_name(filename)

    def save_upload_path(self, source_path, filename):
        self.client.upload_file(source_path, self.bucket, self._key("uploads", filename),
                                ExtraArgs={"ContentType": mimetypes.guess_type(filename)[0] or "application/octet-stream"})
        return filename

    def save_qr_image(self, image, filename):
        output = BytesIO()
        image.save(output, format="PNG")
        output.seek(0)
        self.client.upload_fileobj(output, self.bucket, self._key("qr_codes", filename),
                                   ExtraArgs={"ContentType": "image/png", "CacheControl": "no-store"})
        return filename

    def read_upload(self, filename):
        output = BytesIO()
        self.client.download_fileobj(self.bucket, self._key("uploads", filename), output)
        return output.getvalue()

    def qr_url(self, filename, expires=300):
        return self.client.generate_presigned_url(
            "get_object",
            Params={"Bucket": self.bucket, "Key": self._key("qr_codes", filename)},
            ExpiresIn=expires,
        )

    def delete_upload(self, filename):
        self.client.delete_object(Bucket=self.bucket, Key=self._key("uploads", filename))

    def delete_qr(self, filename):
        self.client.delete_object(Bucket=self.bucket, Key=self._key("qr_codes", filename))

    def backup_media(self, destination):
        os.makedirs(destination, exist_ok=True)
        paginator = self.client.get_paginator("list_objects_v2")
        for prefix, label in (("uploads/", "uploads"), ("qr_codes/", "qr_codes")):
            for page in paginator.paginate(Bucket=self.bucket, Prefix=prefix):
                for item in page.get("Contents", []):
                    key = item["Key"]
                    relative = key[len(prefix):]
                    if not relative or ".." in relative.split("/"):
                        continue
                    target = os.path.realpath(os.path.join(destination, label, relative))
                    root = os.path.realpath(os.path.join(destination, label))
                    if os.path.commonpath([root, target]) != root:
                        continue
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    self.client.download_file(self.bucket, key, target)


_storage = None

def get_storage():
    global _storage
    if _storage is None:
        backend = config.STORAGE_BACKEND
        if backend == "local":
            _storage = LocalStorage()
        elif backend == "s3":
            _storage = S3Storage()
        else:
            raise RuntimeError("STORAGE_BACKEND must be 'local' or 's3'")
    return _storage
