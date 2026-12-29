# TrailGuard - resolve Meko datapack IDs and store them in ../.env
# Pure ASCII, Windows PowerShell 5.1+ / PowerShell 7+ compatible.
# Never prints the API key.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ApiBase = 'https://api.mekodata.ai/api/v1'
$RawName = 'ato-raw-signals'
$ConfirmedName = 'ato-confirmed-patterns'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Fail([string]$Message) {
    Write-Host ("ERROR: " + $Message) -ForegroundColor Red
    exit 1
}

function Get-PropValue($Obj, [string]$Name) {
    if ($null -eq $Obj) { return $null }
    $p = $Obj.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

# ---------------------------------------------------------------- .env load
$envPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\.env'))
if (-not (Test-Path -LiteralPath $envPath)) {
    Fail ".env not found at $envPath (copy .env.example to .env first)."
}

$lines = @([System.IO.File]::ReadAllLines($envPath, $Utf8NoBom))

$apiKey = $null
foreach ($line in $lines) {
    if ($line -match '^\s*MEKO_API_KEY\s*=(.*)$') {
        $apiKey = $Matches[1].Trim().Trim('"').Trim("'").Trim()
    }
}

if ([string]::IsNullOrWhiteSpace($apiKey)) {
    Fail "MEKO_API_KEY is missing or empty in $envPath."
}
if ($apiKey -eq 'REPLACE_WITH_YOUR_MEKO_KEY') {
    Fail "MEKO_API_KEY is still the placeholder value. Put your real key in $envPath."
}
if ($apiKey -notmatch '^mko_tkn_[A-Za-z0-9_-]{10,}$') {
    Fail ("MEKO_API_KEY has an unexpected format (expected 'mko_tkn_' prefix, length " + $apiKey.Length + "). Key not shown.")
}

# ---------------------------------------------------------------- API call
$uri = "$ApiBase/datapacks"
$headers = @{
    'Authorization' = "Bearer $apiKey"
    'Accept'        = 'application/json'
}

$statusCode = $null
$content = $null
try {
    $resp = Invoke-WebRequest -Uri $uri -Method Get -Headers $headers -UserAgent 'trailguard-dev/1.0' -TimeoutSec 30 -UseBasicParsing
    $statusCode = [int]$resp.StatusCode
    $content = $resp.Content
} catch {
    $code = 'n/a'
    $ex = $_.Exception
    $r = Get-PropValue $ex 'Response'
    if ($null -ne $r) {
        $sc = Get-PropValue $r 'StatusCode'
        if ($null -ne $sc) { $code = [string][int]$sc }
    }
    Fail ("Request to $uri failed (HTTP status: $code, error type: " + $ex.GetType().Name + ").")
}

if ($statusCode -ne 200) {
    Fail "Unexpected HTTP status $statusCode from $uri."
}

try {
    $parsed = ConvertFrom-Json -InputObject $content
} catch {
    Fail "HTTP $statusCode but response body is not valid JSON."
}

# ---------------------------------------------------------------- response shapes
$items = $null
if ($parsed -is [System.Array]) {
    $items = @($parsed)
} else {
    $data = Get-PropValue $parsed 'data'
    $pageItems = Get-PropValue $parsed 'items'
    $packs = Get-PropValue $parsed 'datapacks'
    if ($null -ne $data) {
        $items = @($data)
    } elseif ($null -ne $pageItems) {
        $items = @($pageItems)
    } elseif ($null -ne $packs) {
        $items = @($packs)
    } else {
        $items = @()
    }
}

function Get-PackName($Item) {
    foreach ($f in @('datapack_name', 'name')) {
        $v = Get-PropValue $Item $f
        if ($null -ne $v -and -not [string]::IsNullOrWhiteSpace([string]$v)) { return [string]$v }
    }
    return $null
}

function Get-PackId($Item) {
    foreach ($f in @('datapack_id', 'id')) {
        $v = Get-PropValue $Item $f
        if ($null -ne $v -and -not [string]::IsNullOrWhiteSpace([string]$v)) { return [string]$v }
    }
    return $null
}

$rawId = $null
$confirmedId = $null
$seenNames = New-Object System.Collections.Generic.List[string]
foreach ($item in $items) {
    $name = Get-PackName $item
    if ($null -eq $name) { continue }
    $seenNames.Add($name)
    if ($name -ieq $RawName -and $null -eq $rawId) { $rawId = Get-PackId $item }
    if ($name -ieq $ConfirmedName -and $null -eq $confirmedId) { $confirmedId = Get-PackId $item }
}

if ($null -eq $rawId -or $null -eq $confirmedId) {
    $missing = @()
    if ($null -eq $rawId) { $missing += $RawName }
    if ($null -eq $confirmedId) { $missing += $ConfirmedName }
    $shown = ($seenNames | Select-Object -First 25) -join ', '
    if ([string]::IsNullOrEmpty($shown)) { $shown = '<none>' }
    Fail ("HTTP $statusCode; datapack(s) not found: " + ($missing -join ', ') + ". Items returned: " + $items.Count + ". Names seen: " + $shown)
}

# ---------------------------------------------------------------- .env update
$out = New-Object System.Collections.Generic.List[string]
$rawSet = $false
$confSet = $false
foreach ($line in $lines) {
    if ($line -match '^\s*MEKO_RAW_DATAPACK_ID\s*=') {
        $out.Add("MEKO_RAW_DATAPACK_ID=$rawId"); $rawSet = $true
    } elseif ($line -match '^\s*MEKO_CONFIRMED_DATAPACK_ID\s*=') {
        $out.Add("MEKO_CONFIRMED_DATAPACK_ID=$confirmedId"); $confSet = $true
    } else {
        $out.Add($line)
    }
}
if (-not $rawSet) { $out.Add("MEKO_RAW_DATAPACK_ID=$rawId") }
if (-not $confSet) { $out.Add("MEKO_CONFIRMED_DATAPACK_ID=$confirmedId") }

[System.IO.File]::WriteAllText($envPath, (($out -join "`n") + "`n"), $Utf8NoBom)

Write-Host "Updated $envPath (HTTP $statusCode)"
@(
    [PSCustomObject]@{ Datapack = $RawName; DatapackId = $rawId; EnvVar = 'MEKO_RAW_DATAPACK_ID' }
    [PSCustomObject]@{ Datapack = $ConfirmedName; DatapackId = $confirmedId; EnvVar = 'MEKO_CONFIRMED_DATAPACK_ID' }
) | Format-Table -AutoSize | Out-String | Write-Host
exit 0
