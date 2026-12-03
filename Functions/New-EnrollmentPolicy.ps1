function New-EnrollmentPolicy {
    <#
    .SYNOPSIS
    Registers a Certificate Enrollment Policy Server (MS-XCEP) for the current User or for the local Machine.

    .DESCRIPTION
    Retrieves the Enrollment Policy from the given Certificate Enrollment Policy Web Service, and registers the Server
    in the Registry, as the Certificates MMC Snap-In does with "Manage Enrollment Policies". The Server is accessed
    with Kerberos Authentication.

    .OUTPUTS
    Microsoft.Win32.RegistryKey. The Registry Key of the registered Enrollment Policy Server, as Get-EnrollmentPolicy
    returns it.

    .EXAMPLE
    New-EnrollmentPolicy -Url "https://cep01.mydomain.local/ADPolicyProvider_CEP_Kerberos/service.svc/CEP"

    Registers the Enrollment Policy Server for the current User, with Autoenrollment enabled.

    .EXAMPLE
    $Url = "https://cep01.mydomain.local/ADPolicyProvider_CEP_Kerberos/service.svc/CEP"
    New-EnrollmentPolicy -Url $Url -MachineContext -Settings AutoEnrollmentEnabled, UseClientId

    Registers the Enrollment Policy Server for the local Machine. Must be run with Elevation.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([Microsoft.Win32.RegistryKey])]
    param(
        # The URL of the Certificate Enrollment Policy Web Service, ending with "service.svc/CEP". Must use https.
        [Parameter(Mandatory = $True, ValueFromPipeline = $True)]
        [ValidateScript({ ([System.Uri]($_)).IsAbsoluteUri })]
        [ValidateScript({ ([System.Uri]($_)).Scheme.Equals("https") })]
        [String]
        $Url,

        # Settings for the Enrollment Policy Server: "UseClientId", "AutoEnrollmentEnabled" and "AllowUnTrustedCA".
        # Defaults to "AutoEnrollmentEnabled".
        [Parameter(Mandatory = $False)]
        [ValidateSet(
            "UseClientId",
            "AutoEnrollmentEnabled",
            "AllowUnTrustedCA"
        )]
        [String[]]
        $Settings = @("AutoEnrollmentEnabled"),

        # Registers the Enrollment Policy Server for the local Machine instead of the current User.
        # You must execute the Command with Elevation (Run as Administrator) then.
        [Alias("Machine")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $MachineContext
    )

    process {

        if ($MachineContext.IsPresent) {

            if (-not (Test-IsElevated)) {
                Write-Error -Message ("This must be run with Elevation (Run as Administrator) " +
                    "when using the Machine Context!")
                return
            }

            $RegistryRoot = "HKLM:\Software\Microsoft\Cryptography\PolicyServers"
        } else {
            $RegistryRoot = "HKCU:\Software\Microsoft\Cryptography\PolicyServers"
        }

        # Authentication is always Kerberos. A parameter to choose it was drafted, but is not offered yet:
        # [ValidateSet("None", "Anonymous", "Kerberos", "UserName", "ClientCertificate")]
        # [String] $Authentication = "Kerberos"

        <#
            X509AuthNone -- 0
            Anonymous -- 1
            Kerberos -- 2
            UserName -- 4
            ClientCertificate -- 8
        #>
        $Authflags = 0x2

        <#
            PsfLocationGroupPolicy -- 1
            PsfLocationRegistry -- 2
            PsfUseClientId -- 4
            PsfAutoEnrollmentEnabled -- 10 (16)
            PsfAllowUnTrustedCA -- 20 (32)
        #>
        $Flags = 0x2

        switch ($Settings) {
            "UseClientId" { $Flags = $Flags -bor 0x4 }
            "AutoEnrollmentEnabled" { $Flags = $Flags -bor 0x10 }
            "AllowUnTrustedCA" { $Flags = $Flags -bor 0x20 }
        }

        $EnrollmentServerUri = New-Object -TypeName System.Uri($Url)

        # URL paths are matched case-insensitively by the server, so "Service.svc/cep" is the same endpoint
        $Suffix = ($EnrollmentServerUri.PathAndQuery -replace "service\.svc/CEP", "").Trim("/")

        # URL -> ToLower -> Unicode Bytes -> SHA1 Hash -> ToLower
        $Identifier = (Get-Hash -Bytes ([System.Text.Encoding]::Unicode.GetBytes($Url.ToLower())) `
                -HashAlgorithm "SHA1").ToLower()

        if ($PSCmdlet.ShouldProcess("$RegistryRoot\$Identifier", "Register enrollment policy server $Url")) {

            $Response = [xml](Get-XCEPEnrollmentPolicy -ComputerName $EnrollmentServerUri.Host `
                    -Port $EnrollmentServerUri.Port -Suffix $Suffix -ErrorAction Stop)

            # An answer without content, or with something other than a policy (a SOAP fault, say), has no
            # policyID or policyFriendlyName to register
            $PolicyResponse = $null
            if ($null -ne $Response) {
                $PolicyResponse = $Response.SelectSingleNode(
                    "/*[local-name()='Envelope']/*[local-name()='Body']/*[local-name()='GetPoliciesResponse']" +
                    "/*[local-name()='response'][*[local-name()='policyID']][*[local-name()='policyFriendlyName']]")
            }
            if ($null -eq $PolicyResponse) {
                Write-Error -Message ("The enrollment policy server $Url did not answer with an enrollment policy " +
                    "(a GetPoliciesResponse with a policyID and a policyFriendlyName). Nothing was registered.")
                return
            }

            $PolicyId = $PolicyResponse.policyID
            $FriendlyName = $PolicyResponse.policyFriendlyName

            # Confirm = $false: ShouldProcess has asked already, once for the whole policy server
            $Write = @{ Force = $true; ErrorAction = 'SilentlyContinue'; Confirm = $false }
            $Key = "$RegistryRoot\$Identifier"
            New-Item -Path $RegistryRoot @Write | Out-Null
            New-Item -Path $Key @Write | Out-Null
            Set-ItemProperty -Path $Key -Name "URL" -Type String -Value $Url @Write | Out-Null
            Set-ItemProperty -Path $Key -Name "PolicyID" -Type String -Value $PolicyId @Write | Out-Null
            Set-ItemProperty -Path $Key -Name "FriendlyName" -Type String -Value $FriendlyName @Write | Out-Null
            Set-ItemProperty -Path $Key -Name "Flags" -Type DWord -Value $Flags @Write | Out-Null
            Set-ItemProperty -Path $Key -Name "AuthFlags" -Type DWord -Value $Authflags @Write | Out-Null
            Set-ItemProperty -Path $Key -Name "Cost" -Type DWord -Value 0x7ffffffd @Write | Out-Null

            Get-EnrollmentPolicy -Identifier $Identifier -MachineContext:$MachineContext.IsPresent
        }
    }
}
