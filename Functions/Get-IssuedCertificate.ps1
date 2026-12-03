function Get-IssuedCertificate {
    <#
    .SYNOPSIS
    Allows for Submission of a Certificate Request to a Certification Authority.
    Allows for retrieval of a previously issued Certificate from a Certification Authority.

    .OUTPUTS
    An object representing the Enrollment/Retrieval result.

    .EXAMPLE
    New-CertificateRequest -Subject "CN=Test" |
        Get-IssuedCertificate -ConfigString "ca01.mydomain.local\My Enterprise CA" -CertificateTemplate "UserTemplate"

    Creates a Certificate Request and submits it to a Certification Authority via MS-WCCE (RPC/DCOM).

    .EXAMPLE
    $ConfigString = "https://ces01.mydomain.local/My%20Enterprise%20CA%201_CES_Kerberos/service.svc/CES"
    New-CertificateRequest -Subject "CN=Test" |
        Get-IssuedCertificate -ConfigString $ConfigString -CertificateTemplate "UserTemplate"

    Creates a Certificate Request and submits it via MS-WSTEP (Certificate Enrollment Web Service), using Kerberos
    Authentication.

    .EXAMPLE
    $ConfigString = "https://ces01.mydomain.local/My%20Enterprise%20CA%201_CES_UsernamePassword/service.svc/CES"
    $Credential = Get-Credential
    New-CertificateRequest -Subject "CN=Test" |
        Get-IssuedCertificate -ConfigString $ConfigString -CertificateTemplate "UserTemplate" -Credential $Credential

    Creates a Certificate Request and submits it via MS-WSTEP, using Username and Password Authentication.

    .EXAMPLE
    Get-IssuedCertificate -ConfigString "ca01.mydomain.local\My Enterprise CA" -RequestId 12345

    Retrieves the issued Certificate for a previously submitted Certificate Request.
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.PSCustomObject])]
    param (

        # The BASE64 encoded Certificate Request to be submitted to the Certification Authority.
        [Parameter(
            ParameterSetName = "Submit",
            Mandatory = $True,
            ValuefromPipeline = $True
        )]
        [ValidateNotNullOrEmpty()]
        [String]
        $CertificateRequest,

        # The Request Identifier that was given to a previously submitted Certificate Request.
        [Parameter(
            ParameterSetName = "Retrieve",
            Mandatory = $True
        )]
        [ValidateRange(1, [Int]::MaxValue)]
        [Int]
        $RequestId,

        # Uses the machine's identity for submitting the certificate request.
        [Alias("Machine")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $MachineContext,

        # The Configuration String for the Certificate Authority to connect to, either in the Form of
        # "<Hostname>\<Common-Name-of-CA>" for a RPC/DCOM Enrollment or in for Form of
        # "https://<Hostname>/<Common-Name-of-CA>_CES_<Authentication-Type>/service.svc/CES" for a WSTEP (Certificate
        # Enrollment Web Service) Enrollment.
        [Alias("Config")]
        [Parameter(Mandatory = $True)]
        [ValidateNotNullOrEmpty()]
        [String]
        $ConfigString,

        # Optional: The name of the Certificate Template to request a Certificate from.
        # Must be used if the Certificate request does not contain this information.
        [Parameter(
            ParameterSetName = "Submit",
            Mandatory = $False
        )]
        [ValidateNotNullOrEmpty()]
        [String]
        $CertificateTemplate,

        # Credentials when performing a WSTEP Enrollment with Username/Password Authentication.
        [Parameter(Mandatory = $False)]
        [System.Management.Automation.PSCredential]
        $Credential,

        # Thumbprint of an authentication Certificate when performing a WSTEP Enrollment with Client Certificate
        # Authentication.
        [Parameter(Mandatory = $False)]
        [ValidatePattern("^[0-9a-fA-F]{40}$")]
        [String]
        $ClientCertificate,

        # Additional Request Attributes to submit with the Certificate Request, each as "Name:Value".
        [Alias("Attrib")]
        [Parameter(
            ParameterSetName = "Submit",
            Mandatory = $False
        )]
        [String[]]
        $RequestAttributes
    )

    begin {}

    process {

        # Ensuring we work with Elevation when using the machine identity
        if ($MachineContext.IsPresent) {

            if (-not (Test-IsElevated)) {
                Write-Error -Message ("This must be run with Elevation (Run as Administrator) " +
                    "when using the Machine Context!")
                return
            }
        }

        $CertRequest = New-Object -ComObject CertificateAuthority.Request

        try {

            # Configuring the Certificate Request Interface when using the WSTEP Protocol
            if ($ConfigString.StartsWith("https://", [System.StringComparison]::OrdinalIgnoreCase)) {

                # WSTEP with Username and Password Authentication
                if ($ConfigString.EndsWith(
                        "UsernamePassword/service.svc/CES",
                        [System.StringComparison]::OrdinalIgnoreCase
                    )) {

                    if ($Credential) {

                        # Zero the unmanaged copy of the password again as soon as it has been read
                        $PasswordBstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Credential.Password)
                        try {
                            $CertRequest.SetCredential(
                                [Int]$null, # no Window Handle
                                $X509EnrollmentAuthFlags.X509AuthUsername,
                                $Credential.UserName,
                                [Runtime.InteropServices.Marshal]::PtrToStringBSTR($PasswordBstr)
                            )
                        } finally {
                            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($PasswordBstr)
                        }

                    } else {
                        Write-Error -Message "You must provide Authentication Credentials."
                        return
                    }
                }

                # WSTEP with Client Certificate Authentication
                if ($ConfigString.EndsWith(
                        "Certificate/service.svc/CES",
                        [System.StringComparison]::OrdinalIgnoreCase
                    )) {

                    if ($ClientCertificate) {

                        $CertRequest.SetCredential(
                            [Int]$null, # no Window Handle
                            $X509EnrollmentAuthFlags.X509AuthCertificate,
                            $ClientCertificate,
                            [String]::Empty
                        )

                    } else {
                        Write-Error -Message "You must provide a Client Authentication Certificate Thumbprint."
                        return
                    }
                }

                # WSTEP with Kerberos Authentication
                if ($ConfigString.EndsWith(
                        "Kerberos/service.svc/CES",
                        [System.StringComparison]::OrdinalIgnoreCase
                    )) {

                    $CertRequest.SetCredential(
                        [Int]$null, # no Window Handle
                        $X509EnrollmentAuthFlags.X509AuthKerberos,
                        [String]::Empty,
                        [String]::Empty
                    )

                }
            }

            # Submit a Certificate Request
            if ($CertificateRequest) {

                # Additional attributes can be specified here

                # Names and values must be colon separated, while multiple name, value pairs must be newline separated.
                # For example: CertificateTemplate:User\nEMail:User@Domain.com where the \n sequence is converted to a
                # newline separator.

                if ($CertificateTemplate) {
                    # Names and values must be colon separated
                    $RequestAttributes += "CertificateTemplate:$($CertificateTemplate)"
                }

                $Flags = $RequestFlags.CR_IN_ENCODEANY

                if ($MachineContext.IsPresent) {
                    $Flags = $Flags -bor $RequestFlags.CR_IN_MACHINE
                }

                $Status = $CertRequest.Submit(
                    $Flags,
                    $CertificateRequest,
                    # multiple name, value pairs must be newline separated.
                    $($RequestAttributes -join [Environment]::NewLine),
                    $ConfigString
                )
            }

            # Retrieve a pending Certificate Request
            if ($RequestId) {
                $Status = $CertRequest.RetrievePending($RequestId, $ConfigString)
            }

            # Properly formatting Return Code and translate into a meaningful message
            $StatusCode = "0x" + ('{0:x}' -f $CertRequest.GetLastStatus())
            $StatusCodeInt = $CertRequest.GetLastStatus()
            $StatusMessage = (New-Object System.ComponentModel.Win32Exception($CertRequest.GetLastStatus())).Message

            # Process the Submission Result and return it
            switch ($Status) {

                $DispositionType.CR_DISP_INCOMPLETE {

                    [PSCustomObject]@{
                        RequestId      = $CertRequest.GetRequestId()
                        Disposition    = $Status
                        Result         = "Request is incomplete"
                        StatusCode     = $StatusCode
                        StatusCodeInt  = $StatusCodeInt
                        StatusMessage  = $StatusMessage
                        Certificate    = $null
                        RawCertificate = $null
                    }
                }

                $DispositionType.CR_DISP_ERROR {

                    [PSCustomObject]@{
                        RequestId      = $CertRequest.GetRequestId()
                        Disposition    = $Status
                        Result         = "There was an error during submission"
                        StatusCode     = $StatusCode
                        StatusCodeInt  = $StatusCodeInt
                        StatusMessage  = $StatusMessage
                        Certificate    = $null
                        RawCertificate = $null
                    }
                }

                $DispositionType.CR_DISP_DENIED {

                    [PSCustomObject]@{
                        RequestId      = $CertRequest.GetRequestId()
                        Disposition    = $Status
                        Result         = "Request was denied"
                        StatusCode     = $StatusCode
                        StatusCodeInt  = $StatusCodeInt
                        StatusMessage  = $StatusMessage
                        Certificate    = $null
                        RawCertificate = $null
                    }
                }

                $DispositionType.CR_DISP_ISSUED {

                    $CertificateObject = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                        [Convert]::FromBase64String(
                            $CertRequest.GetCertificate($RequestFlags.CR_OUT_BASE64)
                        ))

                    [PSCustomObject]@{
                        RequestId      = $CertRequest.GetRequestId()
                        Disposition    = $Status
                        Result         = "Certificate was issued"
                        StatusCode     = $StatusCode
                        StatusCodeInt  = $StatusCodeInt
                        StatusMessage  = $StatusMessage
                        Certificate    = $CertificateObject
                        RawCertificate = $CertRequest.GetCertificate($RequestFlags.CR_OUT_BASE64HEADER)
                    }
                }

                $DispositionType.CR_DISP_ISSUED_OUT_OF_BAND {

                    [PSCustomObject]@{
                        RequestId      = $CertRequest.GetRequestId()
                        Disposition    = $Status
                        Result         = "Certificate was issued out of band"
                        StatusCode     = $StatusCode
                        StatusCodeInt  = $StatusCodeInt
                        StatusMessage  = $StatusMessage
                        Certificate    = $null
                        RawCertificate = $null
                    }
                }

                $DispositionType.CR_DISP_UNDER_SUBMISSION {

                    [PSCustomObject]@{
                        RequestId      = $CertRequest.GetRequestId()
                        Disposition    = $Status
                        Result         = "Request was taken under submission"
                        StatusCode     = $StatusCode
                        StatusCodeInt  = $StatusCodeInt
                        StatusMessage  = $StatusMessage
                        Certificate    = $null
                        RawCertificate = $null
                    }
                }

                $DispositionType.CR_DISP_REVOKED {

                    [PSCustomObject]@{
                        RequestId      = $CertRequest.GetRequestId()
                        Disposition    = $Status
                        Result         = "Certificate has been revoked"
                        StatusCode     = $StatusCode
                        StatusCodeInt  = $StatusCodeInt
                        StatusMessage  = $StatusMessage
                        Certificate    = $null
                        RawCertificate = $null
                    }
                }

                # This should never happen, but just to be on the safe side
                default {
                    Write-Error -Message ("Retrieved unsupported Disposition Code $Status " +
                        "from the Certification Authority.")
                }

            }
        } finally {
            $CertRequest | Unregister-ComObject
        }

    }

    end {}

}
