#Requires -Version 7.2
<#
.SYNOPSIS
    Builds, signs and publishes a signed release of the MedManager Cloud Connect server (PHP zip, WordPress plugin
    zip, latest.json, latest.json.sig) to GitHub. Runs on the build PC, which holds the release key.

.DESCRIPTION
    1. Refuses a dirty working tree. Version: the VERSION file (commit the bump first); -Version must match it.
       Releases are numbered by date like the MedManager app: yyyy.Mdd.N, N counting from 1 within the day with no
       leading zeros (2026.1220.1, then 2026.1220.2; 2027.105.1 on 5 January). Says so when the date isn't today
       on this PC (local time), and refuses a number that isn't above every earlier release tag. workers/VERSION (the
       copy the Workers server bundles) must match VERSION. Unless -NoUpload: HEAD must be on origin/main, and the
       GitHub workflow "Tests" (job "tests", .github/workflows/tests.yml) must have passed on it (-SkipCiCheck skips
       that check, for when GitHub can't run it; run the tests yourself then: README, Test).
    2. Runs the PHP checks if php is on PATH (syntax of every PHP file, tests/migrations.php, and tests/run.php when
       MMCC_TEST_DSN is set); says so when php is missing.
    3. Builds both zips from git HEAD (not the working tree, so line-ending settings don't matter), reproducibly:
       sorted entries, the commit time as every entry's time, fixed file modes. Contents: tools/release-manifest.json.
    4. Copies mminstall.cpanel.php as a fourth asset, builds the Worker bundle (workers/build-bundle.mjs, needs
       Node.js 22.19+) as a fifth, and writes latest.json (version, published, min_php, commit,
       and per asset: kind, name, size, sha256).
    5. Signs the exact bytes of latest.json with RSA-SHA256 (PKCS#1 v1.5) using the key under alias "medmanager"
       in the PKCS12 keystore at env MEDMANAGER_KEYSTORE (password: env MEDMANAGER_KEYSTORE_PASS), and writes the
       base64 signature to latest.json.sig.
    6. Verifies the signature against the public key embedded in src/Release.php (what installers and updaters use).
    7. Unless -NoUpload: creates the tag v<version> at HEAD and a draft GitHub release, uploads the assets,
       publishes it as the latest release, and checks that releases/latest/download/latest.json serves the new file.
       Token: env GITHUB_TOKEN or -GitHubToken (needs contents: write on the repository). Never printed.

    Output files: dist/<version>/ in the repository (ignored by git).

.EXAMPLE
    $env:MEDMANAGER_KEYSTORE = 'C:\keys\medmanager-release.p12'
    $env:MEDMANAGER_KEYSTORE_PASS = '<password>'
    $env:GITHUB_TOKEN = '<token>'
    pwsh tools/Publish-CloudRelease.ps1 -Version 2026.1220.1

.EXAMPLE
    pwsh tools/Publish-CloudRelease.ps1 -NoUpload      # build, sign and verify only
#>
[CmdletBinding()]
param(
    [string]$Version,
    [switch]$NoUpload,
    [string]$GitHubToken,
    [string]$Repo = 'pigmephasemonkey/medmanager-cloud',
    [string]$KeyAlias = 'medmanager',
    # Publish without the GitHub test results (the workflow didn't run, GitHub is down): run the tests yourself first.
    [switch]$SkipCiCheck,
    # Tests only, together with -NoUpload: verify against this PEM public key instead of the embedded one.
    [string]$TestPublicKeyPem
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Step([string]$text) { Write-Host "==> $text" -ForegroundColor Cyan }
function Fail([string]$text) { Write-Host "ERROR: $text" -ForegroundColor Red; exit 1 }

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$gitExe = (Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)
if (-not $gitExe) { Fail 'git is not on PATH' }
function Invoke-Git {
    $out = & $gitExe @args 2>&1
    if ($LASTEXITCODE -ne 0) { Fail "git $($args -join ' ') failed: $out" }
    return $out
}

if ($TestPublicKeyPem -and -not $NoUpload) { Fail '-TestPublicKeyPem works only with -NoUpload.' }

# ---------------------------------------------------------------- 1. clean tree, version
Step 'Checking the working tree'
$dirty = & $gitExe status --porcelain
if ($LASTEXITCODE -ne 0) { Fail 'not a git repository' }
if ($dirty) { Fail "the working tree has changes; commit or stash them first:`n$($dirty -join "`n")" }

$fileVersion = (Invoke-Git show HEAD:VERSION | Out-String).Trim()
if (-not $Version) { $Version = $fileVersion }
if ($Version -ne $fileVersion) { Fail "-Version $Version does not match VERSION ($fileVersion) in HEAD. Change VERSION, commit, then run again." }
# The Workers server bundles workers/VERSION (a copy of only workers/, as the Deploy to Cloudflare button makes, has no
# ../VERSION), so it must say the same.
$workersVersion = (& $gitExe show HEAD:workers/VERSION 2>$null | Out-String).Trim()
if ($workersVersion -ne $fileVersion) {
    Fail "workers/VERSION ('$workersVersion') does not match VERSION ($fileVersion) in HEAD. Copy VERSION to workers/VERSION, commit, then run again."
}
# Date numbering, as src/Release.php isDateVersion(): yyyy.Mdd.N with no leading zeros.
if ($Version -notmatch '^(20\d\d)\.([1-9]|1[0-2])(\d\d)\.([1-9]\d{0,3})$') {
    Fail "VERSION '$Version' is not a date release yyyy.Mdd.N with no leading zeros (for example 2026.1220.1, or 2027.105.1 for 5 January)."
}
$relDate = [datetime]::MinValue
if (-not [datetime]::TryParseExact("$($Matches[1])-$($Matches[2])-$($Matches[3])", 'yyyy-M-dd', [cultureinfo]::InvariantCulture, 'None', [ref]$relDate)) {
    Fail "VERSION '$Version' names a day that doesn't exist."
}
$today = Get-Date
if ($relDate.Date -ne $today.Date) {
    Write-Host "Note: VERSION $Version is dated $($relDate.ToString('yyyy-MM-dd')), and today on this PC is $($today.ToString('yyyy-MM-dd')). Release numbers follow the local day; continuing." -ForegroundColor Yellow
}
$tag = "v$Version"
$commit = (Invoke-Git rev-parse HEAD | Out-String).Trim()
$commitTime = [DateTimeOffset]::FromUnixTimeSeconds([long]((Invoke-Git log -1 --format=%ct HEAD | Out-String).Trim()))
Write-Host "Version $Version, commit $commit"

if (-not $NoUpload) {
    if (-not $GitHubToken) { $GitHubToken = $env:GITHUB_TOKEN }
    if (-not $GitHubToken) { Fail 'no GitHub token: set env GITHUB_TOKEN or pass -GitHubToken (or use -NoUpload).' }
    Step 'Checking that HEAD is on GitHub and the tag is free'
    Invoke-Git fetch --quiet --tags origin | Out-Null
    $onRemote = & $gitExe branch -r --contains $commit
    if (-not $onRemote) { Fail "commit $commit is not on GitHub yet: push it first." }
    $onMain = & $gitExe branch -r --contains $commit --list 'origin/main'
    if (-not $onMain) { Fail "commit $commit is not on origin/main. Releases are made from main: merge it there first." }
    if (-not $SkipCiCheck) {
        Step 'Checking the test results on GitHub (workflow Tests, job tests)'
        $ciUrl = "https://api.github.com/repos/$Repo/commits/$commit/check-runs?check_name=tests&per_page=50"
        $ciHeaders = @{ Accept = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2022-11-28'; 'User-Agent' = 'Publish-CloudRelease' }
        $runs = $null
        foreach ($auth in @($true, $false)) { # the repository is public: without the token too, if the token can't read checks
            $h = $ciHeaders.Clone()
            if ($auth) { $h.Authorization = "Bearer $GitHubToken" }
            try { $runs = Invoke-RestMethod -Uri $ciUrl -Headers $h; break } catch { $runs = $null }
        }
        if ($null -eq $runs) {
            Fail "could not read the test results for $commit from GitHub. Run again later, or run the tests yourself (README, Test) and pass -SkipCiCheck."
        }
        $all = @($runs.check_runs)
        if ($all.Count -eq 0) {
            Fail "GitHub has no test run (workflow Tests) for $commit yet. Wait for it to finish (Actions tab), then run again; or run the tests yourself and pass -SkipCiCheck."
        }
        if (-not @($all | Where-Object { $_.status -eq 'completed' -and $_.conclusion -eq 'success' })) {
            $states = ($all | ForEach-Object { "$($_.status)/$($_.conclusion)" }) -join ', '
            Fail "the tests for $commit have not passed on GitHub ($states). Fix them first, or wait if they are still running."
        }
        Write-Host 'Tests passed on GitHub.'
    }
    $existing = & $gitExe tag --list $tag
    if ($existing) { Fail "tag $tag exists already. Bump VERSION for a new release." }
    # Updaters install only a higher number, so a new release must be above every earlier one (1.0.0 included).
    $mine = [version]$Version
    foreach ($t in (& $gitExe tag --list 'v*')) {
        $tv = $null
        if ([version]::TryParse($t.Substring(1), [ref]$tv) -and $tv -ge $mine) {
            Fail "release $t is already at or above $Version, so updaters would not install it. Use a higher VERSION."
        }
    }
}

# ---------------------------------------------------------------- 2. PHP checks
Step 'PHP checks'
$php = Get-Command php -ErrorAction SilentlyContinue
if ($php) {
    # The pathspec is filtered here, not passed to git: PowerShell on Linux and macOS expands a wildcard argument of a
    # native command against the current folder, so ls-files '*.php' listed only the top folder's PHP files there.
    $files = @((Invoke-Git ls-files) -split "`n" | Where-Object { $_ -like '*.php' })
    foreach ($f in $files) {
        $out = & php -l $f 2>&1
        if ($LASTEXITCODE -ne 0) { Fail "php -l $f`n$out" }
    }
    Write-Host "php -l: $($files.Count) files OK"
    & php tests/migrations.php
    if ($LASTEXITCODE -ne 0) { Fail 'tests/migrations.php failed' }
    if ($env:MMCC_TEST_DSN) {
        & php tests/run.php
        if ($LASTEXITCODE -ne 0) { Fail 'tests/run.php failed' }
    } else {
        Write-Host 'tests/run.php skipped: it needs a MariaDB test database (set MMCC_TEST_DSN, MMCC_TEST_USER, MMCC_TEST_PASS to run it).' -ForegroundColor Yellow
    }
} else {
    Write-Host 'php is not on PATH: the PHP tests were NOT run. Run them on a machine with PHP and MariaDB first (README, Test).' -ForegroundColor Yellow
}

# ---------------------------------------------------------------- 3. zips
$manifest = Get-Content -Raw (Join-Path $root 'tools/release-manifest.json') | ConvertFrom-Json
$minPhp = [string]$manifest.min_php
$outDir = Join-Path $root "dist/$Version"
if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }
New-Item -ItemType Directory -Force $outDir | Out-Null

# Every file of HEAD (from git archive, so no line-ending conversion), as path -> bytes.
$tarPath = Join-Path $outDir 'head.tar'
& $gitExe -c core.autocrlf=false -c core.eol=lf archive --format=tar -o $tarPath $commit
if ($LASTEXITCODE -ne 0) { Fail 'git archive failed' }
$headFiles = @{}
$stream = [System.IO.File]::OpenRead($tarPath)
try {
    $reader = [System.Formats.Tar.TarReader]::new($stream)
    while ($null -ne ($entry = $reader.GetNextEntry())) {
        if ($entry.EntryType -in @([System.Formats.Tar.TarEntryType]::RegularFile, [System.Formats.Tar.TarEntryType]::V7RegularFile)) {
            $ms = [System.IO.MemoryStream]::new()
            if ($entry.DataStream) { $entry.DataStream.CopyTo($ms) }
            $headFiles[$entry.Name] = $ms.ToArray()
        }
    }
} finally { $stream.Dispose() }
Remove-Item $tarPath

$utf8 = [System.Text.UTF8Encoding]::new($false)

function Build-Zip([string]$kind) {
    $spec = $manifest.$kind
    $name = $spec.zip.Replace('{version}', $Version)
    $top = $spec.top.Replace('{version}', $Version)
    $files = [System.Collections.Generic.SortedDictionary[string, byte[]]]::new([System.StringComparer]::Ordinal)
    foreach ($pair in $spec.map) {
        $src = [string]$pair[0]; $dst = [string]$pair[1]
        $matched = 0
        foreach ($path in $headFiles.Keys) {
            if ($src.EndsWith('/')) {
                if (-not $path.StartsWith($src)) { continue }
                $target = $dst + $path.Substring($src.Length)
            } elseif ($path -eq $src) {
                $target = $dst
            } else { continue }
            $bytes = $headFiles[$path]
            if ($kind -eq 'wordpress' -and $path.StartsWith('wordpress/') -and $path -match '\.(php|txt|md)$') {
                $bytes = $utf8.GetBytes($utf8.GetString($bytes).Replace('@@VERSION@@', $Version))
            }
            $files[$target] = $bytes
            $matched++
        }
        if ($matched -eq 0) { Fail "$kind zip: nothing in HEAD matches $src" }
    }
    $zipPath = Join-Path $outDir $name
    $fs = [System.IO.File]::Create($zipPath)
    try {
        $zip = [System.IO.Compression.ZipArchive]::new($fs, [System.IO.Compression.ZipArchiveMode]::Create)
        foreach ($kv in $files.GetEnumerator()) {
            $e = $zip.CreateEntry("$top/$($kv.Key)", [System.IO.Compression.CompressionLevel]::Optimal)
            $e.LastWriteTime = $commitTime
            $e.ExternalAttributes = 0x81A4 -shl 16   # regular file, mode 0644
            $w = $e.Open()
            $w.Write($kv.Value, 0, $kv.Value.Length)
            $w.Dispose()
        }
        $zip.Dispose()
    } finally { $fs.Dispose() }
    $info = Get-Item $zipPath
    $sha = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLowerInvariant()
    Write-Host ("{0}  {1} bytes, {2} files, sha256 {3}" -f $name, $info.Length, $files.Count, $sha)
    return [ordered]@{ kind = $kind; name = $name; size = [long]$info.Length; sha256 = $sha }
}

Step 'Building the zips'
if (-not $headFiles.ContainsKey('wordpress/medmanager-cloud/medmanager-cloud.php')) { Fail 'the WordPress plugin is missing in HEAD' }
$assets = @((Build-Zip 'php'), (Build-Zip 'wordpress'))
# The cPanel installer goes up as a plain file (same bytes as in HEAD).
$instName = [string]$manifest.installer.file
if (-not $headFiles.ContainsKey($instName)) { Fail "$instName is missing in HEAD" }
$instPath = Join-Path $outDir $instName
[System.IO.File]::WriteAllBytes($instPath, $headFiles[$instName])
$assets += [ordered]@{ kind = 'installer'; name = $instName; size = [long]$headFiles[$instName].Length
    sha256 = (Get-FileHash -Algorithm SHA256 $instPath).Hash.ToLowerInvariant() }
Write-Host ("{0}  {1} bytes, sha256 {2}" -f $instName, $headFiles[$instName].Length, $assets[-1].sha256)

# The Workers server's bundle (workers/build-bundle.mjs: wrangler --dry-run --minify, as one JSON file), which a Worker
# with the self-updater (workers/src/update.ts) deploys after checking its SHA-256 against the signed latest.json.
# Built from the clean tree (= HEAD) with the locked dependencies (npm ci).
Step 'Building the Worker bundle'
$nodeExe = (Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)
if (-not $nodeExe) { Fail 'node is not on PATH: the Worker bundle needs Node.js 22.19 or later (https://nodejs.org)' }
$nodeVer = (& $nodeExe -p 'process.versions.node').Trim()
if ([version]$nodeVer -lt [version]'22.19.0') { Fail "Node.js $nodeVer is too old for wrangler: install 22.19 or later" }
$npmExe = (Get-Command npm -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)
if (-not $npmExe) { Fail 'npm is not on PATH' }
Push-Location (Join-Path $root 'workers')
try {
    & $npmExe ci --no-audit --no-fund --loglevel=error | Out-Host
    if ($LASTEXITCODE -ne 0) { Fail 'npm ci in workers/ failed' }
    $workerName = "medmanager-cloud-worker-$Version.json"
    $workerPath = Join-Path $outDir $workerName
    & $nodeExe build-bundle.mjs $workerPath | Out-Host
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $workerPath)) { Fail 'building the Worker bundle failed' }
} finally { Pop-Location }
$dirtyAfter = & $gitExe status --porcelain
if ($dirtyAfter) { Fail "building the Worker bundle changed tracked files:`n$($dirtyAfter -join "`n")" }
$assets += [ordered]@{ kind = 'worker'; name = $workerName; size = [long](Get-Item $workerPath).Length
    sha256 = (Get-FileHash -Algorithm SHA256 $workerPath).Hash.ToLowerInvariant() }
Write-Host ("{0}  {1} bytes, sha256 {2}" -f $workerName, $assets[-1].size, $assets[-1].sha256)

# ---------------------------------------------------------------- 4. latest.json
Step 'Writing latest.json'
$latest = [ordered]@{
    version   = $Version
    published = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    min_php   = $minPhp
    commit    = $commit
    assets    = $assets
}
$json = ($latest | ConvertTo-Json -Depth 5).Replace("`r`n", "`n") + "`n"
$jsonBytes = $utf8.GetBytes($json)
$jsonPath = Join-Path $outDir 'latest.json'
[System.IO.File]::WriteAllBytes($jsonPath, $jsonBytes)

# ---------------------------------------------------------------- 5. sign
Step "Signing latest.json with alias '$KeyAlias'"
$ksPath = $env:MEDMANAGER_KEYSTORE
$ksPass = $env:MEDMANAGER_KEYSTORE_PASS
if (-not $ksPath -or -not (Test-Path -LiteralPath $ksPath)) { Fail 'env MEDMANAGER_KEYSTORE must name the PKCS12 keystore file.' }
if ($null -eq $ksPass) { Fail 'env MEDMANAGER_KEYSTORE_PASS is not set.' }

# PowerShell can't pass Span arguments, which the .NET key import methods take, so this part is C#.
Add-Type -ReferencedAssemblies @('System.Security.Cryptography.Pkcs', 'System.Formats.Asn1', 'System.Security.Cryptography',
    'System.Runtime', 'System.Collections', 'System.Memory', 'System.Linq') -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

public static class MmccReleaseSigner
{
    const string FriendlyName = "1.2.840.113549.1.9.20";

    static string Alias(Pkcs12SafeBag bag)
    {
        foreach (var attr in bag.Attributes)
            if (attr.Oid.Value == FriendlyName)
                foreach (var v in attr.Values)
                    return new AsnReader(v.RawData, AsnEncodingRules.BER).ReadCharacterString(UniversalTagNumber.BMPString);
        return "";
    }

    /// Signs data (RSA-SHA256, PKCS#1 v1.5) with the private key whose PKCS12 friendlyName (the keytool alias) is
    /// alias. Throws with the aliases it found when there is none.
    public static byte[] Sign(string path, string password, string alias, byte[] data)
    {
        var info = Pkcs12Info.Decode(System.IO.File.ReadAllBytes(path), out _, false);
        if (info.IntegrityMode == Pkcs12IntegrityMode.Password && !info.VerifyMac(password))
            throw new CryptographicException("the keystore password is wrong (MAC check failed)");
        var seen = new List<string>();
        foreach (var safe in info.AuthenticatedSafe)
        {
            if (safe.ConfidentialityMode == Pkcs12ConfidentialityMode.Password)
            {
                try { safe.Decrypt(password); } catch (CryptographicException) { continue; } // certificate bags
            }
            else if (safe.ConfidentialityMode != Pkcs12ConfidentialityMode.None) continue;
            foreach (var bag in safe.GetBags())
            {
                if (bag is not Pkcs12ShroudedKeyBag && bag is not Pkcs12KeyBag) continue;
                var a = Alias(bag);
                seen.Add(a);
                if (!string.Equals(a, alias, StringComparison.Ordinal)) continue;
                using var rsa = RSA.Create();
                if (bag is Pkcs12ShroudedKeyBag s) rsa.ImportEncryptedPkcs8PrivateKey(password, s.EncryptedPkcs8PrivateKey.Span, out _);
                else rsa.ImportPkcs8PrivateKey(((Pkcs12KeyBag)bag).Pkcs8PrivateKey.Span, out _);
                return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
        }
        throw new CryptographicException("no private key with alias '" + alias + "' (aliases found: " + string.Join(", ", seen) + ")");
    }

    public static bool Verify(string publicPem, byte[] data, byte[] signature)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(publicPem);
        return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }
}
'@
try {
    $sigBytes = [MmccReleaseSigner]::Sign((Resolve-Path -LiteralPath $ksPath).Path, $ksPass, $KeyAlias, $jsonBytes)
} catch {
    Fail "signing failed: $($_.Exception.InnerException.Message ?? $_.Exception.Message)"
} finally {
    $ksPass = $null
}
$sigB64 = [Convert]::ToBase64String($sigBytes)
$sigPath = Join-Path $outDir 'latest.json.sig'
[System.IO.File]::WriteAllText($sigPath, $sigB64, [System.Text.Encoding]::ASCII)

# ---------------------------------------------------------------- 6. verify
Step 'Verifying the signature against the public key in src/Release.php'
if ($TestPublicKeyPem) {
    $pem = $TestPublicKeyPem
    Write-Host 'TEST: verifying against -TestPublicKeyPem, not the embedded release key.' -ForegroundColor Yellow
} else {
    $src = $utf8.GetString($headFiles['src/Release.php'])
    $m = [regex]::Match($src, '-----BEGIN PUBLIC KEY-----[\s\S]+?-----END PUBLIC KEY-----')
    if (-not $m.Success) { Fail 'no public key found in src/Release.php' }
    $pem = $m.Value
    foreach ($f in @('mminstall.cpanel.php')) {
        if ($headFiles.ContainsKey($f) -and -not $utf8.GetString($headFiles[$f]).Replace("`r", '').Contains($pem.Replace("`r", ''))) {
            Fail "$f does not carry the same public key as src/Release.php"
        }
    }
}
$check = [System.IO.File]::ReadAllBytes($jsonPath)
$okSig = [MmccReleaseSigner]::Verify($pem, $check, [Convert]::FromBase64String([System.IO.File]::ReadAllText($sigPath)))
if (-not $okSig) { Fail "the signature does not verify against the public key. Wrong keystore entry? (alias '$KeyAlias')" }
foreach ($a in $assets) {
    $sha = (Get-FileHash -Algorithm SHA256 (Join-Path $outDir $a.name)).Hash.ToLowerInvariant()
    if ($sha -ne $a.sha256) { Fail "$($a.name) changed after latest.json was written" }
}
Write-Host 'Signature OK.' -ForegroundColor Green

if ($NoUpload) {
    Step "Done (-NoUpload). Files in $outDir"
    exit 0
}

# ---------------------------------------------------------------- 7. GitHub
$headers = @{
    Authorization          = "Bearer $GitHubToken"
    Accept                 = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
    'User-Agent'           = 'Publish-CloudRelease'
}
$api = "https://api.github.com/repos/$Repo"
function Api([string]$method, [string]$url, $body) {
    try {
        if ($null -ne $body) {
            return Invoke-RestMethod -Method $method -Uri $url -Headers $headers -ContentType 'application/json' -Body ($body | ConvertTo-Json -Depth 5)
        }
        return Invoke-RestMethod -Method $method -Uri $url -Headers $headers
    } catch {
        $status = $_.Exception.Response.StatusCode.value__
        Fail "GitHub $method $url answered $status`: $($_.ErrorDetails.Message)"
    }
}

$prevTag = (& $gitExe describe --tags --abbrev=0 --match 'v[0-9]*' "$commit^" 2>$null)
$log = if ($prevTag) { (& $gitExe log --format='- %s' "$prevTag..$commit") -join "`n" } else { '' }
$notes = "MedManager Cloud Connect server $Version.`n`n" +
    "Install and update: see README.md (Install, Updates). latest.json is signed with MedManager's release key " +
    "(RSA-SHA256, latest.json.sig); it carries the SHA-256 of each zip.`n" +
    $(if ($log) { "`nChanges since $prevTag`:`n$log`n" } else { '' })

Step "Creating tag $tag at $commit"
Api POST "$api/git/refs" @{ ref = "refs/tags/$tag"; sha = $commit } | Out-Null

Step 'Creating the draft release'
$release = Api POST "$api/releases" @{ tag_name = $tag; name = "MedManager Cloud $Version"; body = $notes; draft = $true; prerelease = $false }

Step 'Uploading assets'
$uploadBase = $release.upload_url -replace '\{.*\}$', ''
$uploads = @(
    @{ path = $jsonPath; type = 'application/json' },
    @{ path = $sigPath; type = 'text/plain' }
) + ($assets | ForEach-Object { @{ path = (Join-Path $outDir $_.name); type = $(if ($_.name.EndsWith('.zip')) { 'application/zip' } elseif ($_.name.EndsWith('.json')) { 'application/json' } else { 'text/plain' }) } })
foreach ($u in $uploads) {
    $name = Split-Path -Leaf $u.path
    try {
        Invoke-RestMethod -Method POST -Uri "$uploadBase`?name=$([uri]::EscapeDataString($name))" -Headers $headers `
            -ContentType $u.type -InFile $u.path | Out-Null
    } catch {
        Fail "upload of $name failed ($($_.Exception.Response.StatusCode.value__)): $($_.ErrorDetails.Message). The draft release '$tag' is still there: fix and upload by hand, or delete the draft and the tag."
    }
    Write-Host "  $name"
}

Step 'Publishing the release as latest'
Api PATCH "$api/releases/$($release.id)" @{ draft = $false; make_latest = 'true' } | Out-Null

Step 'Checking releases/latest/download/latest.json'
$ok = $false
for ($i = 0; $i -lt 10 -and -not $ok; $i++) {
    Start-Sleep -Seconds ([Math]::Min(3 * ($i + 1), 15))
    try {
        $tmp = New-TemporaryFile
        Invoke-WebRequest -Uri "https://github.com/$Repo/releases/latest/download/latest.json" -OutFile $tmp -Headers @{ 'User-Agent' = 'Publish-CloudRelease' }
        $ok = [System.Linq.Enumerable]::SequenceEqual([byte[]][System.IO.File]::ReadAllBytes($tmp), [byte[]]$jsonBytes)
        Remove-Item $tmp
    } catch { }
}
if (-not $ok) {
    Write-Host "WARNING: releases/latest/download/latest.json does not serve the new file yet. Check that $tag is marked 'Latest' on GitHub (another release, e.g. server-list, must not be)." -ForegroundColor Yellow
    exit 1
}
& $gitExe fetch --quiet --tags origin
Write-Host "Published ${tag}: https://github.com/$Repo/releases/tag/$tag" -ForegroundColor Green
