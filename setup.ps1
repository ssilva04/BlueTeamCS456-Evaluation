Set-Location $PSScriptRoot
if (Get-Command py -ErrorAction SilentlyContinue) { py -3 app.py }
elseif (Get-Command python -ErrorAction SilentlyContinue) { python app.py }
else { Write-Host "Python 3.8+ required"; exit 1 }