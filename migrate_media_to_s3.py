"""Copy existing local student photos and QR PNGs to the configured S3 bucket.

Run once during a controlled maintenance window after setting STORAGE_BACKEND=s3.
The script never deletes local files. It preserves stored filenames and therefore
does not require a database rewrite.
"""
import os
from PIL import Image

import config
from models import StudentModel
from storage import get_storage


def main():
    storage = get_storage()
    if not storage.is_remote:
        raise RuntimeError("Set STORAGE_BACKEND=s3 and configure the destination bucket first")

    uploaded_students = 0
    missing_students = 0
    for student in StudentModel.get_all():
        filename = student.get("photo_filename")
        if not filename:
            continue
        source = os.path.join(config.UPLOADS_DIR, filename)
        if not os.path.isfile(source):
            missing_students += 1
            continue
        storage.save_upload_path(source, filename)
        uploaded_students += 1

    uploaded_qr = 0
    if os.path.isdir(config.QR_DIR):
        for filename in os.listdir(config.QR_DIR):
            source = os.path.join(config.QR_DIR, filename)
            if not os.path.isfile(source) or not filename.lower().endswith(".png"):
                continue
            with Image.open(source) as image:
                storage.save_qr_image(image, filename)
            uploaded_qr += 1

    print("Media migration completed.")
    print(f"Student photos copied: {uploaded_students}")
    print(f"Student photos missing locally: {missing_students}")
    print(f"QR images copied: {uploaded_qr}")
    print("Local source files were preserved.")


if __name__ == "__main__":
    main()
