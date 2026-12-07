# MarkSmart production startup — Windows PowerShell
$ErrorActionPreference = 'Stop'
$env:APP_ENV = 'production'

$required = @('SECRET_KEY', 'JWT_SECRET_KEY', 'ADMIN_USERNAMES', 'PUBLIC_BASE_URL')
$missing = @($required | Where-Object { -not [Environment]::GetEnvironmentVariable($_) })
$rateUri = [Environment]::GetEnvironmentVariable('RATELIMIT_STORAGE_URI')
$allowMemory = $env:ALLOW_IN_MEMORY_RATE_LIMITS -eq 'true'
if ((-not $rateUri -or $rateUri.StartsWith('memory://')) -and -not $allowMemory) {
    $missing += 'RATELIMIT_STORAGE_URI (Redis URL, or explicitly allow memory for one instance)'
}
if ($missing.Count -gt 0) {
    Write-Error ('Missing required production configuration: ' + ($missing -join ', '))
    exit 2
}

if (-not (Get-Command waitress-serve -ErrorAction SilentlyContinue)) {
    Write-Error 'waitress-serve is not installed. Activate the Python 3.11 environment and install requirements.txt.'
    exit 1
}

$hostAddress = if ($env:HOST) { $env:HOST } else { '0.0.0.0' }
$port = if ($env:PORT) { $env:PORT } else { '5000' }
Write-Host ('Starting MarkSmart with Waitress on ' + $hostAddress + ':' + $port)
waitress-serve --host=$hostAddress --port=$port --threads=2 wsgi:app
