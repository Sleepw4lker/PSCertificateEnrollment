function Install-IssuedCertificate {
    <#
    .SYNOPSIS
    Allows for installing a Certificate onto the local Machine after the
    correspoiding certificate Request was approved by a Certification Authority.

    .OUTPUTS
    The issued Certificate as an X509Certificate2 Data Type.

    .EXAMPLE
    $Response = New-CertificateRequest -Subject "CN=Test" |
        Get-IssuedCertificate -ConfigString "ca01.mydomain.local\My Enterprise CA" -CertificateTemplate "UserTemplate"
    $Response.Certificate | Install-IssuedCertificate

    Creates a Certificate Request, submits it to a Certification Authority and installs the issued Certificate.

    .EXAMPLE
    Install-IssuedCertificate -Path "C:\Temp\IssuedCertificate.cer" -MachineContext -FriendlyName "Web Server"

    Installs an issued Certificate from a File into the Machine Context and sets its Friendly Name.
    #>
    [cmdletbinding(DefaultParameterSetName = "Certificate")]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        # The issued Certificate as an X509Certificate2 Data Type.
        [Parameter(
            ParameterSetName = "Certificate",
            Mandatory = $True,
            ValuefromPipeline = $True
        )]
        [ValidateNotNullorEmpty()]
        [Security.Cryptography.X509Certificates.X509Certificate2]
        $Certificate,

        # Path to a Certificate file on the disk.
        [Parameter(
            ParameterSetName = "Path",
            Mandatory = $True,
            ValuefromPipeline = $True
        )]
        [ValidateScript({ Test-Path -Path $_ })]
        [String]
        $Path,

        # Specify this if the Certificate Request was created in the Machine Context as opposed to the User Context.
        [Alias("Machine")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $MachineContext,

        # Normally, installing untrusted Certificates would not be allowed. The -Force Argument allows installing
        # Certificates for which the Chain cannot be built or which do not chain to a trusted Root Certification
        # Authority Certificate.
        [Parameter(Mandatory = $False)]
        [Switch]
        $Force = $False,

        # Sets the Friendly Name of the installed Certificate.
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [String]
        $FriendlyName
    )

    begin {}

    process {

        # Ensuring we work with Elevation when messing with the Computer Certificate Store
        if ($MachineContext.IsPresent) {

            if (-not (
                    [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
                ).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
                Write-Error -Message ("This must be run with Elevation (Run as Administrator) " +
                    "when using the Machine Context!")
                return
            }
        }

        $EnrollmentObject = New-Object -ComObject X509Enrollment.CX509Enrollment

        $EnrollmentObject.Initialize(
            [int]($MachineContext.IsPresent) + 1
        )

        if ($Path) {

            try {
                $Certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                    (Get-ChildItem -Path $Path).FullName)
            } catch {
                Write-Error -Message $PSItem.Exception.Message
                return
            }
        }

        try {

            if ($Force.IsPresent) {
                $Flags = $InstallResponseRestrictionFlags.AllowUntrustedRoot
            } else {
                $Flags = $InstallResponseRestrictionFlags.AllowNone
            }

            $EnrollmentObject.InstallResponse(
                $Flags,
                [Convert]::ToBase64String($Certificate.RawData),
                $EncodingType.XCN_CRYPT_STRING_BASE64,
                [String]::Empty
            )
        } catch {
            Write-Error -Message $PSItem.Exception.Message
            return
        } finally {
            [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($EnrollmentObject))
        }

        if ($MachineContext.IsPresent) {
            $Certificate = Get-ChildItem -Path "Cert:\LocalMachine\My\$($Certificate.Thumbprint)"
        } else {
            $Certificate = Get-ChildItem -Path "Cert:\CurrentUser\My\$($Certificate.Thumbprint)"
        }

        if ($FriendlyName) {
            $Certificate.FriendlyName = $FriendlyName
        }

        # Return the Certificate if successful
        $Certificate

    }

    end {}
}
