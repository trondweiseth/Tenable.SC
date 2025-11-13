<# =====================================================================
   TENABLE SECURITY CENTER – ACR MANAGEMENT SCRIPT
   Functions for viewing, updating, and resetting Asset Criticality Ratings
   ===================================================================== #>

# ===== CONFIGURATION =====
$global:scURL = "https://contoso.corp"

# ===== API KEYS PER ROLE =====
$global:APIKeys = @{
    user = @{
        AccessKey = "KEY"
        SecretKey = "KEY"
    }
    admin = @{
        AccessKey = "ADMKEY"
        SecretKey = "ADMKEY"
    }
}

# =====================================================================
#   AUTHENTICATION AND HEADER MANAGEMENT
# =====================================================================
function Set-APIHeaders {
    [CmdletBinding()]
    param(
        [ValidateSet("admin", "user")]
        [string]$Role = $global:access
    )

    if (-not $global:APIKeys.ContainsKey($Role)) {
        throw "Invalid role '$Role'. Valid roles: $($global:APIKeys.Keys -join ', ')"
    }

    $keys = $global:APIKeys[$Role]
    $global:headers = @{
        "x-apikey"     = "accessKey=$($keys.AccessKey);secretKey=$($keys.SecretKey)"
        "accept"       = "application/json"
        "content-type" = "application/json"
    }
}

function Set-APIAdminAccess { $global:access = "admin" ; Set-APIHeaders }
function Set-APIUserAccess  { $global:access = "user"  ; Set-APIHeaders }

# Default role
Set-APIUserAccess

# =====================================================================
#   FETCH HOST ASSETS
# =====================================================================
function Get-Hosts {
    [CmdletBinding()]
    param(
        [int]$Limit = 5000
    )
    $url = "$($global:scURL)/rest/hosts?limit=$Limit&fields=id,uuid,ipAddress,dns,name,acr"
    try {
        $resp = (Invoke-RestMethod -Uri $url -Headers $global:headers -Method Get -SkipCertificateCheck).response
        return $resp
    }
    catch {
        Write-Error "Failed to retrieve hosts: $($_.Exception.Message)"
    }
}

# =====================================================================
#   DISPLAY HOSTS WITH ACR INFO
# =====================================================================
function Show-Hosts {
    [CmdletBinding()]
    param(
        [string]$Filter = ""
    )

    $hosts = Get-Hosts
    if ($Filter) { $hosts = $hosts | Where-Object { $_.dns -match $Filter -or $_.ipAddress -match $Filter } }

    $hosts | Select-Object `
        ipAddress,
        @{n='Hostname';e={ if ($_.dns) {$_.dns} else {$_.name} }},
        @{n='ACR';e={$_.acr.score}},
        @{n='OverwrittenACR';e={$_.acr.overwrittenScore}},
        @{n='EffectiveACR';e={ if ($_.acr.overwritten -eq $true) { $_.acr.overwrittenScore } else { $_.acr.score } }},
        @{n='Overwritten';e={$_.acr.overwritten}},
        @{n='UUID';e={$_.uuid}} |
    Format-Table -AutoSize
}

# =====================================================================
#   SET / OVERRIDE MANUAL ACR
# =====================================================================
function Set-ACR {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$UUID,
        [Parameter(Mandatory)][int]$ACR,
        [string]$Notes = "Manual ACR override after risk assessment",
        [string]$Reason = "Business critical system"
    )

    foreach ($u in $UUID) {
        Write-Host "Setting ACR=$ACR for host $u ..."
        $body = @{
            overwritten      = "true"
            overwrittenScore = $ACR
            reasoning        = @(@{ id = 1; label = $Reason })
            notes            = $Notes
        } | ConvertTo-Json

        try {
            Invoke-RestMethod -Uri "$($global:scURL)/rest/hosts/$u/acr" `
                -Headers $global:headers -Method Patch -Body $body -SkipCertificateCheck | Out-Null
            Write-Host "✔ Successfully updated ACR for $u"
        }
        catch {
            Write-Host "❌ Failed to update $u : $($_.Exception.Message)"
        }
    }
}

# =====================================================================
#   RESET ACR TO TENABLE DEFAULT (REMOVE OVERRIDE)
# =====================================================================
function Reset-ACR {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$UUID,
        [string]$Notes = "Reset to automatic ACR calculation"
    )

    foreach ($u in $UUID) {
        Write-Host "Resetting ACR for host $u ..."
        $body = @{
            overwritten      = "false"
            overwrittenScore = -1
            notes            = $Notes
        } | ConvertTo-Json

        try {
            Invoke-RestMethod -Uri "$($global:scURL)/rest/hosts/$u/acr" `
                -Headers $global:headers -Method Patch -Body $body -SkipCertificateCheck | Out-Null
            Write-Host "✔ Successfully reset ACR for $u"
        }
        catch {
            Write-Host "❌ Failed to reset $u : $($_.Exception.Message)"
        }
    }
}

# =====================================================================
#   LIST ALL HOSTS WITH MANUAL ACR OVERRIDES
# =====================================================================
function Get-OverwrittenACR {
    $hosts = Get-Hosts
    $hosts | Where-Object { $_.acr.overwritten -eq $true } |
    Select-Object ipAddress, dns,
        @{n='OverwrittenScore';e={$_.acr.overwrittenScore}},
        @{n='Notes';e={$_.acr.notes}},
        @{n='UUID';e={$_.uuid}} |
    Format-Table -AutoSize
}

# =====================================================================
#   EXAMPLES
# =====================================================================
<#
# Display all hosts or filter by IP/hostname
Show-Hosts
Show-Hosts -Filter "ifs"

# Set manual ACR value
Set-ACR -UUID "0c8e574b-33ef-4a5b-b472-ee0b5b53d809","502fef36-9211-4184-adb3-bee72a9ad86d" -ACR 8

# Reset ACR to Tenable default
Reset-ACR -UUID "0c8e574b-33ef-4a5b-b472-ee0b5b53d809"

# List all hosts with manual ACR overrides
Get-OverwrittenACR
#>
