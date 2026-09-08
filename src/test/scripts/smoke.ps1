# Blog Gateway standalone smoke test (PowerShell).
# Complements the CI regression suite GatewaySecurityIntegrationTest (mvn test).
#
# Prerequisites:
#   1. Redis listening on 127.0.0.1:6379
#   2. Gateway running on 8080:    java -jar target/blog-gateway-1.0.0.jar
#   3. Mock upstream on 9001:      javac MockUpstream.java; java MockUpstream
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File smoke.ps1
#
# Covers: login, JWT check, anti-replay, proxy forwarding, permission denial,
# missing token, illegal chars, secondary auth, anti-tamper signature,
# response encryption, refresh, logout blacklist.

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http

$base = 'http://127.0.0.1:8080'
$masterSecret = 'gateway-default-sign-secret-change-me'

$handler = [System.Net.Http.HttpClientHandler]::new()
$handler.UseCookies = $false
$client = [System.Net.Http.HttpClient]::new($handler)
$client.Timeout = [TimeSpan]::FromSeconds(15)

$results = New-Object System.Collections.Generic.List[object]

function Add-Result { param($Name, $Pass, $Detail)
    $script:results.Add([pscustomobject]@{ Name = $Name; Pass = [bool]$Pass; Detail = $Detail })
}

function Send-Req { param([string]$Method, [string]$Uri, [hashtable]$Headers = @{}, [string]$Body = $null)
    $m = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method), $Uri)
    foreach ($k in $Headers.Keys) { $m.Headers.TryAddWithoutValidation($k, [string]$Headers[$k]) | Out-Null }
    if (-not [string]::IsNullOrEmpty($Body)) {
        $m.Content = [System.Net.Http.StringContent]::new($Body, [Text.Encoding]::UTF8, 'application/json')
    }
    $resp = $client.SendAsync($m).GetAwaiter().GetResult()
    $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    [pscustomobject]@{ Status = [int]$resp.StatusCode; Body = $text }
}

function New-Nonce { [Guid]::NewGuid().ToString('N') }

function Get-DerivedKeyRaw { param([string]$Secret, [string]$Uid)
    $h = [System.Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($Secret))
    $h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Uid))
}

function Get-Signature { param([byte[]]$KeyRaw, [string]$Method, [string]$Path, [string]$Ts, [string]$Nonce, [string]$BodyStr)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $bodyBytes = [Text.Encoding]::UTF8.GetBytes($BodyStr)
    $bodyHex = -join ($sha.ComputeHash($bodyBytes) | ForEach-Object { $_.ToString('x2') })
    $sts = $Method + "`n" + $Path + "`n" + $Ts + "`n" + $Nonce + "`n" + $bodyHex
    $h = [System.Security.Cryptography.HMACSHA256]::new($KeyRaw)
    [Convert]::ToBase64String($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($sts)))
}

function Do-Login { param([string]$User, [string]$Pass)
    $nonce = New-Nonce
    $ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds().ToString()
    $body = '{"username":"' + $User + '","password":"' + $Pass + '"}'
    $r = Send-Req -Method 'POST' -Uri "$base/auth/login" -Headers @{ 'X-Nonce' = $nonce; 'X-Timestamp' = $ts } -Body $body
    @{ Resp = $r; Nonce = $nonce }
}

function Parse-Json { param([string]$Text)
    try { $Text | ConvertFrom-Json } catch { $null }
}

# ============ T01: login admin ============
$l1 = Do-Login -User 'admin' -Pass 'admin123'
$j1 = Parse-Json $l1.Resp.Body
$t01 = ($l1.Resp.Status -eq 200) -and ($null -ne $j1) -and ($j1.code -eq 200) -and $j1.data.accessToken -and $j1.data.signKey -and $j1.data.csrfToken
Add-Result 'T01 login admin' $t01 ("status=" + $l1.Resp.Status + " hasToken=" + [bool]$j1.data.accessToken)
$admin = $j1.data

# ============ T02: /auth/check with token ============
$r2 = Send-Req -Method 'GET' -Uri "$base/auth/check" -Headers @{ 'Authorization' = ('Bearer ' + $admin.accessToken) }
$j2 = Parse-Json $r2.Body
$t02 = ($r2.Status -eq 200) -and ($j2.data.valid -eq $true) -and ($j2.data.username -eq 'admin')
Add-Result 'T02 auth check (JWT valid)' $t02 ("status=" + $r2.Status + " username=" + $j2.data.username)

# ============ T03: replay same nonce -> 403/4003 ============
$ts3 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds().ToString()
$body3 = '{"username":"admin","password":"admin123"}'
$r3 = Send-Req -Method 'POST' -Uri "$base/auth/login" -Headers @{ 'X-Nonce' = $l1.Nonce; 'X-Timestamp' = $ts3 } -Body $body3
$j3 = Parse-Json $r3.Body
$t03 = ($r3.Status -eq 403) -and ($j3.code -eq 4003)
Add-Result 'T03 anti-replay (nonce reuse)' $t03 ("status=" + $r3.Status + " code=" + $j3.code)

# ============ T04: proxy forwarding via reader token ============
$l4 = Do-Login -User 'reader' -Pass 'reader123'
$j4 = Parse-Json $l4.Resp.Body
$reader = $j4.data
$r4 = Send-Req -Method 'GET' -Uri "$base/api/blog/list" -Headers @{ 'Authorization' = ('Bearer ' + $reader.accessToken) }
$t04 = ($r4.Status -eq 200) -and ($r4.Body -match 'mock-blog')
Add-Result 'T04 proxy forward /api/blog/list' $t04 ("status=" + $r4.Status + " body=" + $r4.Body.Substring(0, [Math]::Min(80, $r4.Body.Length)))

# ============ T05: permission denied (reader lacks user:read) ============
$r5 = Send-Req -Method 'GET' -Uri "$base/api/user/me" -Headers @{ 'Authorization' = ('Bearer ' + $reader.accessToken) }
$j5 = Parse-Json $r5.Body
$t05 = ($r5.Status -eq 403) -and ($j5.code -eq 403)
Add-Result 'T05 permission denied' $t05 ("status=" + $r5.Status + " code=" + $j5.code)

# ============ T06: no token -> 401 ============
$r6 = Send-Req -Method 'GET' -Uri "$base/api/blog/list"
$j6 = Parse-Json $r6.Body
$t06 = ($r6.Status -eq 401)
Add-Result 'T06 missing token -> 401' $t06 ("status=" + $r6.Status + " code=" + $j6.code)

# ============ T07: illegal char in query -> 400/4001 ============
$r7 = Send-Req -Method 'GET' -Uri ($base + '/api/blog/list?name=%3Cscript%3Ealert(1)%3C/script%3E') -Headers @{ 'Authorization' = ('Bearer ' + $admin.accessToken) }
$j7 = Parse-Json $r7.Body
$t07 = ($r7.Status -eq 400) -and ($j7.code -eq 4001)
Add-Result 'T07 illegal char (XSS in query)' $t07 ("status=" + $r7.Status + " code=" + $j7.code)

# ============ T08: admin route without secondary token -> 403/4008 ============
$r8 = Send-Req -Method 'GET' -Uri "$base/api/blog/admin/list" -Headers @{ 'Authorization' = ('Bearer ' + $admin.accessToken) }
$t08 = ($r8.Status -eq 403)
Add-Result 'T08 secondary auth required' $t08 ("status=" + $r8.Status + " bodyLen=" + $r8.Body.Length)

# ============ T09: secondary password -> short token (signed POST) ============
$ts9 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds().ToString()
$nonce9 = New-Nonce
$body9 = '{"password":"admin123"}'
$keyRaw = Get-DerivedKeyRaw -Secret $masterSecret -Uid 'admin'
$sig9 = Get-Signature -KeyRaw $keyRaw -Method 'POST' -Path '/auth/secondary' -Ts $ts9 -Nonce $nonce9 -BodyStr $body9
$r9 = Send-Req -Method 'POST' -Uri "$base/auth/secondary" -Headers @{
    'Authorization' = ('Bearer ' + $admin.accessToken)
    'X-Nonce' = $nonce9; 'X-Timestamp' = $ts9
    'X-CSRF-Token' = $admin.csrfToken; 'Cookie' = ('CSRF-TOKEN=' + $admin.csrfToken)
    'X-Signature' = $sig9
} -Body $body9
$j9 = Parse-Json $r9.Body
$t09 = ($r9.Status -eq 200) -and ($j9.code -eq 200) -and $j9.data.secondaryToken
Add-Result 'T09 secondary password verify (HMAC signed)' $t09 ("status=" + $r9.Status + " code=" + $j9.code)
$secondaryToken = $j9.data.secondaryToken

# ============ T09b: wrong signature -> 403/4004 ============
$r9b = Send-Req -Method 'POST' -Uri "$base/auth/secondary" -Headers @{
    'Authorization' = ('Bearer ' + $admin.accessToken)
    'X-Nonce' = (New-Nonce); 'X-Timestamp' = $ts9
    'X-CSRF-Token' = $admin.csrfToken; 'Cookie' = ('CSRF-TOKEN=' + $admin.csrfToken)
    'X-Signature' = 'AAAAinvalidsignatureAAAA='
} -Body $body9
$j9b = Parse-Json $r9b.Body
$t09b = ($r9b.Status -eq 403) -and ($j9b.code -eq 4004)
Add-Result 'T09b anti-tamper (bad signature)' $t09b ("status=" + $r9b.Status + " code=" + $j9b.code)

# ============ T10: admin route with secondary -> 200 + encrypted body ============
$r10 = Send-Req -Method 'GET' -Uri "$base/api/blog/admin/list" -Headers @{
    'Authorization' = ('Bearer ' + $admin.accessToken)
    'X-Secondary-Token' = $secondaryToken
}
$isBase64 = ($r10.Body -match '^[A-Za-z0-9+/]+={0,2}$') -and ($r10.Body.Length -gt 16)
$t10 = ($r10.Status -eq 200) -and $isBase64 -and ($r10.Body -notmatch 'mock-blog')
Add-Result 'T10 proxy + response encrypted' $t10 ("status=" + $r10.Status + " encrypted=" + $isBase64 + " len=" + $r10.Body.Length)

# ============ T11: refresh token -> new access ============
$ts11 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds().ToString()
$nonce11 = New-Nonce
$body11 = '{"refreshToken":"' + $admin.refreshToken + '"}'
$r11 = Send-Req -Method 'POST' -Uri "$base/auth/refresh" -Headers @{ 'X-Nonce' = $nonce11; 'X-Timestamp' = $ts11 } -Body $body11
$j11 = Parse-Json $r11.Body
$t11 = ($r11.Status -eq 200) -and ($j11.code -eq 200) -and $j11.data.accessToken
Add-Result 'T11 refresh token exchange' $t11 ("status=" + $r11.Status + " code=" + $j11.code)

# ============ T12: logout (signed POST with CSRF) ============
$ts12 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds().ToString()
$nonce12 = New-Nonce
$sig12 = Get-Signature -KeyRaw $keyRaw -Method 'POST' -Path '/auth/logout' -Ts $ts12 -Nonce $nonce12 -BodyStr ''
$r12 = Send-Req -Method 'POST' -Uri "$base/auth/logout" -Headers @{
    'Authorization' = ('Bearer ' + $admin.accessToken)
    'X-Nonce' = $nonce12; 'X-Timestamp' = $ts12
    'X-CSRF-Token' = $admin.csrfToken; 'Cookie' = ('CSRF-TOKEN=' + $admin.csrfToken)
    'X-Signature' = $sig12
}
$j12 = Parse-Json $r12.Body
$t12 = ($r12.Status -eq 200) -and ($j12.code -eq 200)
Add-Result 'T12 logout (blacklist write)' $t12 ("status=" + $r12.Status + " code=" + $j12.code)

# ============ T13: token revoked after logout -> 401/4007 ============
$r13 = Send-Req -Method 'GET' -Uri "$base/auth/check" -Headers @{ 'Authorization' = ('Bearer ' + $admin.accessToken) }
$j13 = Parse-Json $r13.Body
$t13 = ($r13.Status -eq 401) -and ($j13.code -eq 4007)
Add-Result 'T13 revoked token rejected' $t13 ("status=" + $r13.Status + " code=" + $j13.code)

# ============ summary ============
$pass = ($results | Where-Object { $_.Pass }).Count
$fail = $results.Count - $pass
Write-Output '================ SMOKE TEST RESULTS ================'
foreach ($r in $results) {
    $tag = if ($r.Pass) { 'PASS' } else { 'FAIL' }
    Write-Output ("[$tag] " + $r.Name + "  (" + $r.Detail + ")")
}
Write-Output ("TOTAL: " + $results.Count + "  PASS: " + $pass + "  FAIL: " + $fail)
