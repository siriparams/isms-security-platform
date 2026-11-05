# ============================================================
# ISMS WINDOWS ASSET DISCOVERY AGENT
# ============================================================
$ErrorActionPreference = "Continue"
# ------------------------------------------------------------
# CONFIGURATIONS
# ------------------------------------------------------------
$AgentVersion = "1.0.0"
$ServerUrl = "http://127.0.0.1:5000/agent/assets"
$HeartbeatUrl = "http://127.0.0.1:5000/agent/heartbeat"
$HeartbeatIntervalSeconds = 300
$AgentApiKey = "isms_agent_2026_secure_key"
$OutputFile = Join-Path $PSScriptRoot "asset.json"
# ------------------------------------------------------------
# SAFE EXECUTION HELPER
# ------------------------------------------------------------
function Invoke-Safe {
    param (
        [scriptblock]$Script
    )
    try {
        return & $Script
    }
    catch {
        return $null
    }
}
# ------------------------------------------------------------
# HEARTBEAT
# ------------------------------------------------------------
function Send-Heartbeat {
    param (
        [string]$MachineGuid,
        [string]$SmbiosUuid
    )
    try {
        $heartbeat = [ordered]@{
            machine_guid = $MachineGuid
            smbios_uuid = $SmbiosUuid
            agent_version = $AgentVersion
            timestamp = (Get-Date).ToUniversalTime().ToString("o")
            last_used = (Get-Date).ToUniversalTime().ToString("o")
        }
        $heartbeatJson = $heartbeat | ConvertTo-Json -Depth 10
        $headers = @{
            "X-Agent-API-Key" = $AgentApiKey
        }
        $response = Invoke-RestMethod `
            -Uri $HeartbeatUrl `
            -Method Post `
            -Headers $headers `
            -Body $heartbeatJson `
            -ContentType "application/json"
        Write-Host "Heartbeat: $($response.online_status)"
        return $true
    }
    catch {
        Write-Host "Heartbeat failed: $($_.Exception.Message)"
        return $false
    }
}
# ------------------------------------------------------------
# START
# ------------------------------------------------------------
Write-Host ""
Write-Host "============================================"
Write-Host " ISMS Windows Asset Discovery Agent"
Write-Host "============================================"
Write-Host ""
$DiscoveryTimestamp = (Get-Date).ToUniversalTime().ToString("o")
# ============================================================
# DEVICE IDENTITY
# ============================================================
$deviceIdentity = [ordered]@{
    SMBIOS_UUID          = $null
    Machine_GUID         = $null
    TPM_Present          = $false
    TPM_Spec_Version     = $null
    TPM_EK_PublicKeyHash = $null
}
# SMBIOS UUID
$computerProduct = Invoke-Safe {
    Get-CimInstance Win32_ComputerSystemProduct
}
if ($computerProduct) {
    $deviceIdentity.SMBIOS_UUID = $computerProduct.UUID
}
# Machine GUID
$machineGuid = Invoke-Safe {
    Get-ItemProperty `
        -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" `
        -Name "MachineGuid"
}
if ($machineGuid) {
    $deviceIdentity.Machine_GUID = $machineGuid.MachineGuid
}
# TPM
$tpm = Invoke-Safe {
    Get-Tpm
}
if ($tpm) {
    $deviceIdentity.TPM_Present = [bool]$tpm.TpmPresent
    $tpmInfo = Invoke-Safe {
        Get-CimInstance `
            -Namespace "root\CIMV2\Security\MicrosoftTpm" `
            -ClassName Win32_Tpm
    }
    if ($tpmInfo) {
        $deviceIdentity.TPM_Spec_Version = $tpmInfo.SpecVersion
    }
    # TPM Endorsement Key information
    if ($deviceIdentity.TPM_Present) {
        $tpmEk = Invoke-Safe {
            Get-TpmEndorsementKeyInfo -HashAlgorithm Sha256
        }
        if ($tpmEk) {
            if ($tpmEk.PublicKeyHash) {
                $deviceIdentity.TPM_EK_PublicKeyHash =
                    [string]$tpmEk.PublicKeyHash
            }
        }
    }
}
# ============================================================
# HOST IDENTITY
# ============================================================
$computerSystem = Invoke-Safe {
    Get-CimInstance Win32_ComputerSystem
}
$hostname = $env:COMPUTERNAME
$fqdn = $null
try {
    $fqdn = [System.Net.Dns]::GetHostEntry($hostname).HostName
}
catch {
    $fqdn = $hostname
}
$domain = $null
$domainJoined = $false
if ($computerSystem) {
    $domain = $computerSystem.Domain
    $domainJoined = [bool]$computerSystem.PartOfDomain
}
$hostIdentity = [ordered]@{
    Hostname        = $hostname
    FQDN            = $fqdn
    Domain          = $domain
    Local_Device_Name = $hostname
    Domain_Joined   = $domainJoined
}
# ============================================================
# HARDWARE
# ============================================================
$hardware = [ordered]@{
    Manufacturer = $null
    Model        = $null
    Serial_Number = $null
    CPU          = @()
    RAM_GB       = $null
    Disks        = @()
}
if ($computerSystem) {
    $hardware.Manufacturer = $computerSystem.Manufacturer
    $hardware.Model = $computerSystem.Model
    if ($computerSystem.TotalPhysicalMemory) {
        $hardware.RAM_GB = [math]::Round(
            $computerSystem.TotalPhysicalMemory / 1GB,
            2
        )
    }
}
$bios = Invoke-Safe {
    Get-CimInstance Win32_BIOS
}
if ($bios) {
    $hardware.Serial_Number = $bios.SerialNumber
}
# CPU
$processors = Invoke-Safe {
    Get-CimInstance Win32_Processor
}
foreach ($processor in @($processors)) {
    $hardware.CPU += [ordered]@{
        Name             = $processor.Name
        Manufacturer     = $processor.Manufacturer
        Cores            = $processor.NumberOfCores
        LogicalProcessors = $processor.NumberOfLogicalProcessors
    }
}
# Disks
$diskInfo = Invoke-Safe {
    Get-CimInstance Win32_DiskDrive
}
foreach ($disk in @($diskInfo)) {
    $diskSizeGB = $null
    if ($disk.Size) {
        $diskSizeGB = [math]::Round(
            $disk.Size / 1GB,
            2
        )
    }
    $hardware.Disks += [ordered]@{
        Model        = $disk.Model
        Manufacturer = $disk.Manufacturer
        Serial_Number = $disk.SerialNumber
        Size_GB      = $diskSizeGB
        Interface    = $disk.InterfaceType
    }
}
# ============================================================
# NETWORK
# ============================================================
$network = @()
$ipConfigurations = Invoke-Safe {
    Get-NetIPConfiguration
}
foreach ($adapter in @($ipConfigurations)) {
    if (-not $adapter) {
        continue
    }
    $ipAddresses = @()
    if ($adapter.IPv4Address) {
        $ipAddresses = @(
            $adapter.IPv4Address.IPAddress
        )
    }
    $gateways = @()
    if ($adapter.IPv4DefaultGateway) {
        $gateways = @(
            $adapter.IPv4DefaultGateway.NextHop
        )
    }
    $dnsServers = @()
    if ($adapter.DNSServer) {
        $dnsServers = @(
            $adapter.DNSServer.ServerAddresses
        )
    }
    $network += [ordered]@{
        Interface   = $adapter.InterfaceAlias
        MAC_Address = if ($adapter.NetAdapter) {
            $adapter.NetAdapter.MacAddress
        }
        else {
            $null
        }
        IP_Address  = $ipAddresses
        Gateway     = $gateways
        DNS         = $dnsServers
    }
}
# Fallback
if ($network.Count -eq 0) {
    $legacyAdapters = Invoke-Safe {
        Get-CimInstance Win32_NetworkAdapterConfiguration |
            Where-Object {
                $_.IPEnabled -eq $true
            }
    }
    foreach ($adapter in @($legacyAdapters)) {
        $network += [ordered]@{
            Interface   = $adapter.Description
            MAC_Address = $adapter.MACAddress
            IP_Address  = @(
                $adapter.IPAddress |
                    Where-Object {
                        $_ -match "^\\\\\d{1,3}(\\\\\\\\.\\\\\d{1,3}){3}$"
                    }
            )
            Gateway = @(
                $adapter.DefaultIPGateway
            )
            DNS = @(
                $adapter.DNSServerSearchOrder
            )
        }
    }
}

$networkSecurity = [ordered]@{
    PhysicalInterfaces = @()
    ActivePhysicalInterfaceCount = $null
    WiFiEnabled = $null
    WiFiConnected = $null
    BluetoothEnabled = $null
    EvidenceAvailable = $false
    CollectionErrors = @()
}
try {
    $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop)
    foreach ($adapter in $adapters) {
        $networkSecurity.PhysicalInterfaces += [ordered]@{
            Name = $adapter.Name
            InterfaceDescription = $adapter.InterfaceDescription
            InterfaceType = if ($adapter.Name -match 'Wi-?Fi|Wireless|WLAN' -or $adapter.InterfaceDescription -match 'Wi-?Fi|Wireless|WLAN|802\.11') { 'WiFi' } else { 'WiredOrOther' }
            Status = [string]$adapter.Status
            Enabled = ([string]$adapter.Status -ne 'Disabled')
            Connected = ([string]$adapter.Status -eq 'Up')
        }
    }
    $networkSecurity.ActivePhysicalInterfaceCount = @($networkSecurity.PhysicalInterfaces | Where-Object { $_.Connected }).Count
    $wifiAdapters = @($networkSecurity.PhysicalInterfaces | Where-Object { $_.InterfaceType -eq 'WiFi' })
    if ($wifiAdapters.Count -gt 0) {
        $networkSecurity.WiFiEnabled = @($wifiAdapters | Where-Object { $_.Enabled }).Count -gt 0
        $networkSecurity.WiFiConnected = @($wifiAdapters | Where-Object { $_.Connected }).Count -gt 0
    } else {
        $networkSecurity.WiFiEnabled = $false
        $networkSecurity.WiFiConnected = $false
    }
    $networkSecurity.EvidenceAvailable = $true
} catch {
    $networkSecurity.CollectionErrors += "Physical network adapter collection failed: $($_.Exception.Message)"
}
try {
    $bluetoothDevices = @(Get-PnpDevice -Class Bluetooth -PresentOnly -ErrorAction Stop)
    $bluetoothRadios = @($bluetoothDevices | Where-Object { $_.FriendlyName -match 'Radio|Wireless|Bluetooth' })
    if ($bluetoothRadios.Count -gt 0) {
        $networkSecurity.BluetoothEnabled = @($bluetoothRadios | Where-Object { $_.Status -eq 'OK' }).Count -gt 0
    } else {
        $networkSecurity.BluetoothEnabled = $false
    }
} catch {
    $networkSecurity.CollectionErrors += "Bluetooth status collection failed: $($_.Exception.Message)"
}

# ============================================================
# OPERATING SYSTEM
# ============================================================
$osInfoCim = Invoke-Safe {
    Get-CimInstance Win32_OperatingSystem
}
$osEdition = $null
$osVersion = $null
$osBuild = $null
$lastBoot = $null
if ($osInfoCim) {
    $osEdition = $osInfoCim.Caption
    $osVersion = $osInfoCim.Version
    $osBuild = $osInfoCim.BuildNumber
    if ($osInfoCim.LastBootUpTime) {
        try {
            $bootDate = [DateTime]$osInfoCim.LastBootUpTime
            $lastBoot = $bootDate.ToUniversalTime().ToString("o")
        }
        catch {
            $lastBoot = $null
        }
    }
}
# ============================================================
# SECURE BOOT
# ============================================================
$secureBoot = $null
try {
    $secureBootResult =
        Confirm-SecureBootUEFI -ErrorAction Stop
    $secureBoot = [bool]$secureBootResult
}
catch {
    try {
        $secureBootRegistry =
            Get-ItemProperty `
                -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State" `
                -Name "UEFISecureBootEnabled" `
                -ErrorAction Stop
        $secureBootValue =
            [int]$secureBootRegistry.UEFISecureBootEnabled
        if ($secureBootValue -eq 1) {
            $secureBoot = $true
        }
        elseif ($secureBootValue -eq 0) {
            $secureBoot = $false
        }
    }
    catch {
        $secureBoot = $null
    }
}
$os = [ordered]@{
    Edition     = $osEdition
    Version     = $osVersion
    Build       = $osBuild
    Last_Boot   = $lastBoot
    Secure_Boot = $secureBoot
}
# ============================================================
# MANAGEMENT
# ============================================================
$management = @()
$management += [ordered]@{
    Name          = "Windows Management"
    Present       = $true
    Agent_Version = $AgentVersion
    Last_Check_In = $DiscoveryTimestamp
}
# MDM / Intune
$intunePresent = $false
$intunePaths = @(
    "HKLM:\SOFTWARE\Microsoft\Enrollments",
    "HKLM:\SOFTWARE\Microsoft\PolicyManager"
)
foreach ($path in $intunePaths) {
    if (Test-Path $path) {
        $intunePresent = $true
        break
    }
}
$management += [ordered]@{
    Name          = "MDM / Intune"
    Present       = $intunePresent
    Version       = $null
    Last_Check_In = $null
}
# ============================================================
# ------------------------------------------------------------
# RUNNING WINDOWS SERVICES
# ------------------------------------------------------------
$runningServices = @()
$flaggedServices = @()
$optionalServiceReasons = @{
    "SSDPSRV" = "SSDP Discovery is running; it is usually unnecessary unless UPnP discovery is required."
    "upnphost" = "UPnP Device Host is running; it is usually unnecessary unless UPnP devices are required."
    "Fax" = "Fax service is running; it is unnecessary if the endpoint does not use Windows Fax."
    "MapsBroker" = "Downloaded Maps Manager is running; it is usually unnecessary on managed endpoints."
    "RetailDemo" = "Retail Demo service is running; it is unnecessary on normal production endpoints."
    "WMPNetworkSvc" = "Windows Media Player Network Sharing Service is running; it is usually unnecessary unless media sharing is required."
    "XblAuthManager" = "Xbox Live Auth Manager is running; it is unnecessary on a non-gaming business endpoint."
    "XblGameSave" = "Xbox Live Game Save is running; it is unnecessary on a non-gaming business endpoint."
    "XboxGipSvc" = "Xbox Accessory Management Service is running; it is unnecessary if Xbox accessories are not used."
    "XboxNetApiSvc" = "Xbox Live Networking Service is running; it is unnecessary on a non-gaming business endpoint."
}
$serviceScan = Invoke-Safe {
    Get-CimInstance Win32_Service |
        Where-Object {
            $_.State -eq "Running"
        }
}
foreach ($service in @($serviceScan)) {
    if (-not $service) {
        continue
    }
    $flagged = $optionalServiceReasons.ContainsKey($service.Name)
    $serviceRecord = [ordered]@{
        Name         = $service.Name
        DisplayName  = $service.DisplayName
        Status       = $service.State
        StartType    = $service.StartMode
        Flagged      = $flagged
        Reason       = if ($flagged) {
            $optionalServiceReasons[$service.Name]
        }
        else {
            $null
        }
    }
    $runningServices += $serviceRecord
    if ($flagged) {
        $flaggedServices += $serviceRecord
    }
}
$serviceScanResult = [ordered]@{
    Running_Count = $runningServices.Count
    Flagged_Count = $flaggedServices.Count
    Flagged_Services = $flaggedServices
}
# # SECURITY POSTURE
# ============================================================
# ------------------------------------------------------------
# FIREWALL
# ------------------------------------------------------------
$firewallProfiles = @()
$profiles = Invoke-Safe {
    Get-NetFirewallProfile
}
foreach ($profile in @($profiles)) {
    $firewallProfiles += [ordered]@{
        Profile = $profile.Name
        Enabled = if ($profile.Enabled) {
            $true
        }
        else {
            $false
        }
    }
}
# ------------------------------------------------------------
# ANTIVIRUS / EDR
# ------------------------------------------------------------
$antivirus = @()
$securityProducts = Invoke-Safe {
    Get-CimInstance `
        -Namespace "root\SecurityCenter2" `
        -ClassName AntiVirusProduct
}
foreach ($product in @($securityProducts)) {
    if ($product) {
        $antivirus += [ordered]@{
            DisplayName           = $product.displayName
            ProductState          = $product.productState
            PathToSignedProductExe =
                $product.pathToSignedProductExe
        }
    }
}
$edrPresent = ($antivirus.Count -gt 0)

# ------------------------------------------------------------
# ANTIVIRUS SIGNATURE UPDATE POLICY: 7 DAYS
# Microsoft Defender signature freshness evidence.
# If Defender status cannot be queried, leave the result UNKNOWN.
# ------------------------------------------------------------
$antivirusUpdatePolicy = [ordered]@{
    Policy_ID = "AV-UPDATE-007"
    Maximum_Age_Days = 7
    Last_Signature_Update = $null
    Signature_Age_Days = $null
    Status = "UNKNOWN"
    EvidenceAvailable = $false
    Product = "Microsoft Defender"
}

try {
    $defenderStatus = Get-MpComputerStatus -ErrorAction Stop
    $lastUpdated = $defenderStatus.AntivirusSignatureLastUpdated

    if ($null -ne $lastUpdated -and $lastUpdated -is [datetime]) {
        $ageDays = ((Get-Date) - $lastUpdated).TotalDays

        $antivirusUpdatePolicy.Last_Signature_Update =
            $lastUpdated.ToUniversalTime().ToString("o")
        $antivirusUpdatePolicy.Signature_Age_Days =
            [math]::Round($ageDays, 2)
        $antivirusUpdatePolicy.EvidenceAvailable = $true

        if ($ageDays -ge 0 -and $ageDays -le 7) {
            $antivirusUpdatePolicy.Status = "PASS"
        }
        else {
            $antivirusUpdatePolicy.Status = "FAIL"
        }
    }
}
catch {
    Write-Warning "Unable to collect Microsoft Defender signature update date: $($_.Exception.Message)"
}

# ------------------------------------------------------------
# WINDOWS UPDATE
# ------------------------------------------------------------
$updateStatus = $null
try {
    $updateSession =
        New-Object -ComObject Microsoft.Update.Session
    $updateSearcher =
        $updateSession.CreateUpdateSearcher()
    $searchResult =
        $updateSearcher.Search(
            "IsInstalled=0 and IsHidden=0"
        )
    $pendingUpdates =
        $searchResult.Updates.Count
    $updateStatus = [ordered]@{
        Pending_Updates = $pendingUpdates
        Status = if ($pendingUpdates -eq 0) {
            "Up to date"
        }
        else {
            "Updates pending"
        }
    }
}
catch {
    $updateStatus = $null
}
# ------------------------------------------------------------
# ENCRYPTION / BITLOCKER
# ------------------------------------------------------------
$encryption = @()
$bitlockerVolumes = Invoke-Safe {
    Get-BitLockerVolume
}
foreach ($volume in @($bitlockerVolumes)) {
    if ($volume) {
        $encryption += [ordered]@{
            MountPoint        = $volume.MountPoint
            VolumeStatus      = $volume.VolumeStatus
            ProtectionStatus  = $volume.ProtectionStatus
            EncryptionMethod  = $volume.EncryptionMethod
            EncryptionPercent = $volume.EncryptionPercentage
        }
    }
}
# Fallback encryption information
if ($encryption.Count -eq 0) {
    $encryptableVolumes = Invoke-Safe {
        Get-CimInstance `
            -Namespace "root\CIMV2\Security\MicrosoftVolumeEncryption" `
            -ClassName Win32_EncryptableVolume
    }
    foreach ($volume in @($encryptableVolumes)) {
        if (-not $volume) {
            continue
        }
        $encryptionMethod = $null
        $conversionStatus = $null
        $protectionStatus = $null
        try {
            $methodResult =
                Invoke-Safe {
                    $volume.GetEncryptionMethod()
                }
            if ($methodResult) {
                $encryptionMethod =
                    $methodResult.EncryptionMethod
            }
        }
        catch {}
        try {
            $conversionResult =
                Invoke-Safe {
                    $volume.GetConversionStatus()
                }
            if ($conversionResult) {
                $conversionStatus =
                    $conversionResult.ConversionStatus
            }
        }
        catch {}
        try {
            $protectionResult =
                Invoke-Safe {
                    $volume.GetProtectionStatus()
                }
            if ($protectionResult) {
                $protectionStatus =
                    $protectionResult.ProtectionStatus
            }
        }
        catch {}
        $encryption += [ordered]@{
            MountPoint       = $volume.DriveLetter
            ConversionStatus = $conversionStatus
            ProtectionStatus = $protectionStatus
            EncryptionMethod = $encryptionMethod
        }
    }
}
# ------------------------------------------------------------
# LOCAL ADMINISTRATORS
# ------------------------------------------------------------
$localAdministrators = @()
$localAdmins = Invoke-Safe {
    Get-LocalGroupMember -Group "Administrators"
}
foreach ($admin in @($localAdmins)) {
    if ($admin) {
        $localAdministrators += [ordered]@{
            Name   = $admin.Name
            ObjectClass = $admin.ObjectClass
            PrincipalSource = $admin.PrincipalSource
        }
    }
}
# ------------------------------------------------------------
# SYSTEM LOCK POLICY
# ------------------------------------------------------------
$systemLockPolicy = [ordered]@{
    InactivityTimeoutSeconds = $null
    ScreenSaverEnabled = $null
    ScreenSaverSecure = $null
    EvidenceAvailable = $false
}
try {
    $personalizationPath = "HKCU:\Control Panel\Desktop"
    if (Test-Path $personalizationPath) {
        $desktopSettings = Get-ItemProperty -Path $personalizationPath -ErrorAction Stop
        $screenSaverEnabled = $desktopSettings.ScreenSaveActive
        $screenSaverSecure = $desktopSettings.ScreenSaverIsSecure
        $timeout = $null
        if ($desktopSettings.ScreenSaveTimeOut -match '^\d+$') {
            $timeout = [int]$desktopSettings.ScreenSaveTimeOut
        }
        $systemLockPolicy.ScreenSaverEnabled = if ($screenSaverEnabled -eq "1") { $true } elseif ($screenSaverEnabled -eq "0") { $false } else { $null }
        $systemLockPolicy.ScreenSaverSecure = if ($screenSaverSecure -eq "1") { $true } elseif ($screenSaverSecure -eq "0") { $false } else { $null }
        $systemLockPolicy.InactivityTimeoutSeconds = $timeout
        $systemLockPolicy.EvidenceAvailable = $true
    }
}
catch {
    $systemLockPolicy.EvidenceAvailable = $false
}
# ------------------------------------------------------------
# PASSWORD POLICY
# ------------------------------------------------------------
$passwordPolicy = [ordered]@{
    MinimumPasswordLength = $null
    MaximumPasswordAgeDays = $null
    MinimumPasswordAgeDays = $null
    PasswordHistorySize = $null
    PasswordComplexityEnabled = $null
    ReversiblePasswordStorageEnabled = $null
    EvidenceAvailable = $false
    CollectionError = $null
}
$passwordPolicyPath = Join-Path $env:TEMP "isms-password-policy.cfg"
try {
        $exportOutput = & secedit.exe /export /cfg $passwordPolicyPath 2>&1
    if (-not (Test-Path $passwordPolicyPath)) {
        throw "Windows security policy export failed. Output: $exportOutput"
    }
    $policyLines = Get-Content -Path $passwordPolicyPath -ErrorAction Stop
    $policyMap = @{}
    foreach ($line in $policyLines) {
        if ($line -match '^\s*(MinimumPasswordLength|MaximumPasswordAge|MinimumPasswordAge|PasswordHistorySize|PasswordComplexity|ClearTextPassword)\s*=\s*(-?\d+)\s*$') {
            $policyMap[$Matches[1]] = [int]$Matches[2]
        }
    }
    if ($policyMap.ContainsKey("MinimumPasswordLength")) {
        $passwordPolicy.MinimumPasswordLength = $policyMap["MinimumPasswordLength"]
    }
    if ($policyMap.ContainsKey("MaximumPasswordAge")) {
        $age = $policyMap["MaximumPasswordAge"]
        $passwordPolicy.MaximumPasswordAgeDays = if ($age -ge 0) { $age } else { -1 }
    }
    if ($policyMap.ContainsKey("MinimumPasswordAge")) {
        $passwordPolicy.MinimumPasswordAgeDays = $policyMap["MinimumPasswordAge"]
    }
    if ($policyMap.ContainsKey("PasswordHistorySize")) {
        $passwordPolicy.PasswordHistorySize = $policyMap["PasswordHistorySize"]
    }
    if ($policyMap.ContainsKey("PasswordComplexity")) {
        $passwordPolicy.PasswordComplexityEnabled = ($policyMap["PasswordComplexity"] -eq 1)
    }
    if ($policyMap.ContainsKey("ClearTextPassword")) {
        $passwordPolicy.ReversiblePasswordStorageEnabled = ($policyMap["ClearTextPassword"] -eq 1)
    }
    $passwordPolicy.EvidenceAvailable = $policyMap.Count -gt 0
    if (-not $passwordPolicy.EvidenceAvailable) {
        $passwordPolicy.CollectionError = "No password policy values were found in the exported policy."
    }
}
catch {
    $passwordPolicy.EvidenceAvailable = $false
    $passwordPolicy.CollectionError = $_.Exception.Message
}

# USB STORAGE SECURITY
$usbStorageSecurity = [ordered]@{
    USBStorageStartValue = $null
    USBStorageAccessEnabled = $null
    EvidenceAvailable = $false
}
try {
    $usbPath = "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR"
    if (Test-Path $usbPath) {
        $usbStart = (Get-ItemProperty -Path $usbPath -Name Start -ErrorAction Stop).Start
        $usbStorageSecurity.USBStorageStartValue = [int]$usbStart
        $usbStorageSecurity.USBStorageAccessEnabled = ([int]$usbStart -eq 3)
        $usbStorageSecurity.EvidenceAvailable = $true
    }
}
catch {
    $usbStorageSecurity.EvidenceAvailable = $false
}

# ------------------------------------------------------------
# SYSTEM BOOT / WINDOWS SIGN-IN SECURITY
# ------------------------------------------------------------
$bootSecurity = [ordered]@{
    BiosPasswordStatus = "MANUAL REVIEW"
    WindowsAutoLogonEnabled = $null
    EvidenceAvailable = $false
    CollectionNote = "BIOS/UEFI password cannot be reliably verified from Windows; verify directly in firmware settings."
}

try {
    $winlogonPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"

    $winlogon = Get-ItemProperty `
        -Path $winlogonPath `
        -ErrorAction Stop

    $autoLogonValue = [string]$winlogon.AutoAdminLogon

    if ($autoLogonValue -eq "1") {
        $bootSecurity.WindowsAutoLogonEnabled = $true
        $bootSecurity.EvidenceAvailable = $true
    }
    elseif ($autoLogonValue -eq "0") {

        $bootSecurity.WindowsAutoLogonEnabled = $false
        $bootSecurity.EvidenceAvailable = $true
    }
    else {
        $bootSecurity.WindowsAutoLogonEnabled = $null
        $bootSecurity.EvidenceAvailable = $false
    }
}
catch {
    $bootSecurity.WindowsAutoLogonEnabled = $null
    $bootSecurity.EvidenceAvailable = $false
}

# ------------------------------------------------------------
# SECURITY POSTURE OBJECT
# ------------------------------------------------------------
$securityPosture = [ordered]@{
    Firewall = $firewallProfiles
    Antivirus_EDR = $antivirus
    Antivirus_Update_Policy = $antivirusUpdatePolicy
    EDR_Present = $edrPresent
    Update_Status = $updateStatus
    Encryption = $encryption
    Local_Administrators = $localAdministrators
    Services = $serviceScanResult
    System_Lock = $systemLockPolicy
    Password_Policy = $passwordPolicy
    Network_Interface_Security = $networkSecurity
    USB_Storage = $usbStorageSecurity
    Boot_Security = $bootSecurity
}
# ============================================================
# SOFTWARE INVENTORY
# ============================================================
$software = @()
$softwarePaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
foreach ($path in $softwarePaths) {
    $applications = Invoke-Safe {
        Get-ItemProperty $path
    }
    foreach ($app in @($applications)) {
        if (
            $app.DisplayName -and
            $app.DisplayName.Trim() -ne ""
        ) {
            $software += [ordered]@{
                Name      = $app.DisplayName
                Publisher = $app.Publisher
                Version   = $app.DisplayVersion
            }
        }
    }
}
# Remove duplicate software entries
$software = @(
    $software |
        Sort-Object Name, Publisher, Version -Unique
)
# ============================================================
# USER CONTEXT
# ============================================================
$currentUser = $env:USERNAME
$lastLoggedUser = $null
try {
    $lastLoggedUser =
        (Get-CimInstance Win32_ComputerSystem).UserName
}
catch {
    $lastLoggedUser = $currentUser
}
$userContext = [ordered]@{
    Current_User     = $currentUser
    Last_Logged_User = $lastLoggedUser
    Domain           = $domain
    Domain_Joined    = $domainJoined
}
# ============================================================
# COMPLETE ASSET OBJECT
# ============================================================
$asset = [ordered]@{
    discovery_timestamp = $DiscoveryTimestamp
    platform = "Windows"
    device_identity = $deviceIdentity
    host_identity = $hostIdentity
    hardware = $hardware
    network = @($network)
    os = $os
    management = @($management)
    security_posture = $securityPosture
    software = @($software)
    user_context = $userContext
    agent_version = $AgentVersion
}
# ============================================================
# CREATE JSON
# ============================================================
try {
    $json = $asset |
        ConvertTo-Json -Depth 15
    $json |
        Out-File `
            -FilePath $OutputFile `
            -Encoding UTF8
    Write-Host ""
    Write-Host "============================================"
    Write-Host " Asset Discovery Completed"
    Write-Host "============================================"
    Write-Host ""
    Write-Host "Agent Version: $AgentVersion"
    Write-Host "Asset JSON created:"
    Write-Host $OutputFile
    Write-Host ""
}
catch {
    Write-Host ""
    Write-Host "ERROR: Could not create asset.json"
    Write-Host $_.Exception.Message
    Write-Host ""
    exit 1
}
# ============================================================
# SEND ASSET TO ISMS SERVER
# ============================================================
Write-Host ""
Write-Host "============================================"
Write-Host " Sending asset to ISMS server..."
Write-Host "============================================"
Write-Host ""
try {
    $headers = @{
        "X-Agent-API-Key" = $AgentApiKey
    }
    $response = Invoke-RestMethod `
        -Uri $ServerUrl `
        -Method Post `
        -Headers $headers `
        -Body $json `
        -ContentType "application/json"
    Write-Host ""
    Write-Host "Asset sent successfully."
    if ($response) {
        $response | ConvertTo-Json -Depth 10 | Write-Host
    }
}
catch {
    Write-Host "Failed to send asset to ISMS server."
    if ($_.ErrorDetails.Message) {
        Write-Host $_.ErrorDetails.Message
    }
    else {
        Write-Host $_.Exception.Message
    }
    exit 1
}
# ============================================================
# CONTINUOUS HEARTBEAT
# ============================================================
$machineGuidForHeartbeat = $deviceIdentity.Machine_GUID
$smbiosUuidForHeartbeat = $deviceIdentity.SMBIOS_UUID
if (-not $machineGuidForHeartbeat -or -not $smbiosUuidForHeartbeat) {
    Write-Host "ERROR: Machine GUID or SMBIOS UUID is missing."
    exit 1
}
Write-Host ""
Write-Host "============================================"
Write-Host " ISMS Heartbeat started"
Write-Host "============================================"
Write-Host "Heartbeat interval: $HeartbeatIntervalSeconds seconds"
Write-Host "Press Ctrl+C to stop."
Write-Host ""
while ($true) {
    Send-Heartbeat `
        -MachineGuid $machineGuidForHeartbeat `
        -SmbiosUuid $smbiosUuidForHeartbeat
    Start-Sleep -Seconds $HeartbeatIntervalSeconds
}