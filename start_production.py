#!/usr/bin/env python3
"""Production entry point for Waitress (Windows) or Gunicorn (Linux)."""
import os
import platform
import sys


def check_environment():
    required = ['SECRET_KEY', 'JWT_SECRET_KEY', 'ADMIN_USERNAMES', 'PUBLIC_BASE_URL']
    missing = [name for name in required if not os.environ.get(name)]
    allow_memory = os.environ.get('ALLOW_IN_MEMORY_RATE_LIMITS', 'false').lower() == 'true'
    rate_uri = os.environ.get('RATELIMIT_STORAGE_URI', '').strip()
    if (not rate_uri or rate_uri.startswith('memory://')) and not allow_memory:
        missing.append('RATELIMIT_STORAGE_URI (Redis URL, or explicitly allow memory for one instance)')
    if missing:
        print('Missing required production configuration:')
        for name in missing:
            print(' - ' + name)
        return False
    os.environ['APP_ENV'] = 'production'
    return True


def generate_secret_keys():
    """Print independent random secrets for an operator to store securely."""
    import secrets
    return secrets.token_hex(32), secrets.token_hex(32)


def start_waitress(host, port, threads=2):
    from waitress import serve
    from wsgi import application
    serve(application, host=host, port=port, threads=threads, channel_timeout=120)


def start_gunicorn(host, port, workers=1):
    import gunicorn.app.wsgiapp as gunicorn_app
    sys.argv = [
        'gunicorn', 'wsgi:app',
        '--workers', str(workers),
        '--threads', '2',
        '--bind', host + ':' + str(port),
        '--timeout', '120',
        '--graceful-timeout', '30',
        '--access-logfile', '-',
        '--access-logformat', '%(s)s %(b)s %(D)s',
        '--error-logfile', '-',
    ]
    gunicorn_app.run()


def main():
    if not check_environment():
        return 2
    host = os.environ.get('HOST', '0.0.0.0')
    port = int(os.environ.get('PORT', '5000'))
    workers = max(1, int(os.environ.get('WEB_CONCURRENCY', os.environ.get('WORKERS', '1'))))
    if platform.system().lower() == 'windows':
        start_waitress(host, port, threads=2)
    else:
        start_gunicorn(host, port, workers=workers)
    return 0


if __name__ == '__main__':
    sys.exit(main())
