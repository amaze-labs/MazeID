{HEADER}
$ErrorActionPreference = 'Stop'
$DeviceName = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String({NAME_B64})) # device name
$Ssid = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String({SSID_B64})) # network name
$PfxPasswordText = {PASSWORD}
$IssuerDerB64 = {ISSUER_B64} # issuing CA subject (DER, base64)
$PfxBytes = [Convert]::FromBase64String('{PFX_B64}')
$XmlBytes = [Convert]::FromBase64String('{XML_B64}')
$WorkDir = Join-Path $env:TEMP ({WORKDIR_PREFIX} + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $WorkDir | Out-Null
try {
    {COMMENT_REMOVE}
    Get-ChildItem -Path 'Cert:\CurrentUser\My' |
        Where-Object { [Convert]::ToBase64String($_.IssuerName.RawData) -eq $IssuerDerB64 } |
        ForEach-Object { Remove-Item -LiteralPath $_.PSPath -Force -DeleteKey }
    $PfxPath = Join-Path $WorkDir 'device.pfx'
    [IO.File]::WriteAllBytes($PfxPath, $PfxBytes)
    $PfxPassword = ConvertTo-SecureString -String $PfxPasswordText -AsPlainText -Force
    Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation 'Cert:\CurrentUser\My' -Password $PfxPassword | Out-Null
    Remove-Item -Force $PfxPath

    $XmlPath = Join-Path $WorkDir 'wlan-profile.xml'
    [IO.File]::WriteAllBytes($XmlPath, $XmlBytes)
    $NetshOutput = netsh.exe wlan add profile filename="$XmlPath" user=current
    if ($LASTEXITCODE -ne 0) {
        throw ({MSG_NETSH} + ($NetshOutput -join ' '))
    }
    Write-Host ''
    Write-Host {MSG_DONE}
    Write-Host {MSG_AUTO}
}
catch {
    Write-Host ''
    Write-Host {MSG_ERROR}
}
finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $WorkDir
    $PfxPasswordText = $null
}
Write-Host ''
Read-Host {MSG_PRESS_ENTER} | Out-Null
