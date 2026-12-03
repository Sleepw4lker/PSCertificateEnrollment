function Get-SCEPCertificate {
    <#
    .SYNOPSIS
    Requests a Certificate from an SCEP Server via the SCEP Protocol.
    This works on Windows 8.1 and newer Operating Systems.

    .NOTES
    CertificateTemplate, Eku, AppPolicy, IssuancePolicy, KeyUsage, Smime and Sid only add Extensions to the Certificate
    Request.
    Whether they make it into the issued Certificate is up to the SCEP Server and the CA behind it.
    They cannot be combined with SigningCert, as a Renewal inherits its Extensions from that Certificate.

    .OUTPUTS
    System.Security.Cryptography.X509Certificates.X509Certificate. Returns the issued Certificate returned by the SCEP
    Server.

    .EXAMPLE
    Get-SCEPCertificate -ComputerName "ndes01.mydomain.local" -Subject "CN=Test" -ChallengePassword "BDE00774A789610F"

    Requests a new Certificate from the SCEP Server, using a previously obtained Challenge Password.

    .EXAMPLE
    Get-ChildItem -Path Cert:\CurrentUser\My\85CF977C7E32CE808E9D92C61FDB9A43437DC4A2 |
        Get-SCEPCertificate -ComputerName "ndes01.mydomain.local"

    Renews an existing Certificate via SCEP, signing the Request with that Certificate.
    #>
    [cmdletbinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    [Alias("Get-NDESCertificate")]
    # An exception in docs/conventions/powershell.md, "Where this repository departs from these conventions".
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'ChallengePassword',
        Justification = 'Published interface; the challenge is carried in clear text in the PKCS#10 request anyway')]
    param(
        # Specifies the Host Name or IP Address of the SCEP Server.
        # If using SSL, this must match the SCEP Server's identity as specified in its SSL Server Certificate.
        [Parameter(Mandatory = $True)]
        [String]
        $ComputerName,

        # By default, the Key for Certificate Request gets created in the current User's Context.
        # By specifying this Parameter, it will be created as a Machine Key.
        # You must execute the Command with Elevation (Run as Administrator) then.
        [Alias("Machine")]
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [Switch]
        $MachineContext,

        # Specifies the Subject DN for the Certificate.
        # May be left empty if you specify a DnsName, Upn or IP instead.
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [ValidateNotNullOrEmpty()]
        [String]
        $Subject,

        # Specifies one or more DNS Names to be written into the Subject Alternative Name (SAN) Extension of the
        # Certificate Request.
        # May be left Empty if you specify a Subject, Upn or IP instead.
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [Alias("DnsName")]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
                $_ | ForEach-Object -Process {
                    [System.Uri]::CheckHostName($_) -eq [System.UriHostnameType]::Dns
                }
            })]
        [String[]]
        $Dns,

        # Specifies one or more User Principal Names to be written into the Subject Alternative Name (SAN) Extension of
        # the Certificate Request.
        # May be left Empty if you specify a Subject, DnsName or IP instead.
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [Alias("UserPrincipalName")]
        [ValidateNotNullOrEmpty()]
        [mailaddress[]]
        $Upn,

        # Specifies one or more E-Mail addresses (RFC 822) to be written into the Subject Alternative Name (SAN)
        # Extension of the Certificate Request.
        # May be left Empty if you specify a Subject, DnsName, Upn or IP instead.
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [Alias("RFC822Name")]
        [Alias("E-Mail")]
        [ValidateNotNullOrEmpty()]
        [mailaddress[]]
        $Email,

        # Specifies or more IP Addresses to be written into the Subject Alternative Name (SAN) Extension of the
        # Certificate Request.
        # May be left Empty if you specify a Subject, DnsName or Upn instead.
        [Alias("IPAddress")]
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [System.Net.IPAddress[]]
        $IP,

        # Specifies the Object Identifier of a Certificate Template to be written into the Certificate Template
        # Information Extension of the Certificate Request.
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [ValidatePattern("^([0-2])((\.0)|(\.[1-9][0-9]*))*$")]
        [String]
        $CertificateTemplate,

        # Specifies one or more Enhanced Key Usages to be included in the Certificate Request.
        # They get identified by their Friendly Name.
        [Alias("EnhancedKeyUsage")]
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [ValidateSet(
            "EnrollmentAgent",
            "ClientAuthentication",
            "CodeSigning",
            "LifeTimeSigning",
            "DocumentSigning",
            "DocumentEncryption",
            "EncryptingFileSystem",
            "FileRecovery",
            "IPSecEndSystem",
            "IPSecIKEIntermediate",
            "IPSecTunnelEndpoint",
            "IPSecUser",
            "KeyRecovery",
            "KDCAuthentication",
            "SecureEmail",
            "ServerAuthentication",
            "SmartCardLogon",
            "TimeStamping",
            "OCSPSigning",
            "RemoteDesktopAuthentication",
            "PrivateKeyArchival"
        )]
        [String[]]
        $Eku,

        # Specifies one or more Application Policies to be included in the Certificate Request.
        # They get identified by their Friendly Name.
        [Alias("ApplicationPolicy")]
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [ValidateSet(
            "EnrollmentAgent",
            "ClientAuthentication",
            "CodeSigning",
            "LifeTimeSigning",
            "DocumentSigning",
            "DocumentEncryption",
            "EncryptingFileSystem",
            "FileRecovery",
            "IPSecEndSystem",
            "IPSecIKEIntermediate",
            "IPSecTunnelEndpoint",
            "IPSecUser",
            "KeyRecovery",
            "KDCAuthentication",
            "SecureEmail",
            "ServerAuthentication",
            "SmartCardLogon",
            "TimeStamping",
            "OCSPSigning",
            "RemoteDesktopAuthentication",
            "PrivateKeyArchival"
        )]
        [String[]]
        $AppPolicy,

        # Specifies one or more Issuance Policies to be included in the Certificate Policies Extension of the
        # Certificate Request.
        # They get identified by their Object Identifier.
        [Alias("IssuancePolicies")]
        [Alias("CertificatePolicy")]
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [ValidatePattern("^([0-2])((\.0)|(\.[1-9][0-9]*))*$")]
        [String[]]
        $IssuancePolicy,

        # Specifies the Key Usage to be included in the Certificate Request.
        # Unlike New-CertificateRequest, no Key Usage Extension is included unless specified.
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [ValidateSet(
            "CrlSign",
            "DataEncipherment",
            "DecipherOnly",
            "DigitalSignature",
            "EncipherOnly",
            "KeyAgreement",
            "KeyCertSign",
            "KeyEncipherment",
            "None",
            "NonRepudiation"
        )]
        [String[]]
        $KeyUsage,

        # Specifies the S/MIME Capabilities the requestor supports.
        [Alias("SmimeCapabilities")]
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [ValidateSet(
            "des",
            "des3",
            "rc2",
            "rc4",
            "des3wrap",
            "rc2wrap",
            "aes128",
            "aes192",
            "aes256",
            "aes128wrap",
            "aes192wrap",
            "aes256wrap",
            "md5",
            "sha1",
            "sha256",
            "sha384",
            "sha512"
        )]
        [String[]]
        $Smime,

        # Specifies a Security Identifier to be written into the szOID_NTDS_CA_SECURITY_EXT Extension of the Certificate
        # Request.
        [Alias("SecurityIdentifier")]
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern("^S-1-5-21-[0-9]*-[0-9]*-[0-9]*-[0-9]*$")]
        [String]
        $Sid,

        # Specifies the Challenge Password used to authenticate to the SCEP Server.
        # Not necessary if the SCEP Server doesn't require a Password, or if you specify a SigningCert.
        [Parameter(
            ParameterSetName = "NewRequest",
            Mandatory = $False
        )]
        [ValidateNotNullOrEmpty()]
        [String]
        $ChallengePassword,

        # Specifies the Signing Certificate used to sign the SCEP Certificate Request.
        # Can be passed to the Command via the Pipeline.
        # Use this when you already have a Certificate issued by the SCEP Server and just want to renew it.
        # Subject Information will be taken from this Certificate as otherwise NDES would deny the Request if there is a
        # mismatch.
        [Parameter(
            ParameterSetName = "RenewalRequest",
            ValuefromPipeline = $True,
            Mandatory = $False
        )]
        [ValidateScript({
                # Read from a certificate store: one built in memory has no PSParentPath at all
                ($_.HasPrivateKey) -and ($_.PSObject.Properties['PSParentPath']) -and ($null -ne $_.PSParentPath)
            })]
        [Security.Cryptography.X509Certificates.X509Certificate2]
        $SigningCert,

        # Specifies the Cryptographic Service Provider (CSP) or Key Storage Provider (KSP) to be used for the Private
        # Key of the Certificate.
        # You can specify any CSP or KSP that is installed on the System.
        # Defaults to the Microsoft Software Key Storage Provider.
        [Alias("KeyStorageProvider")]
        [Parameter(Mandatory = $False)]
        [ValidateScript({
                $Ksp = $_
                [bool](Get-KeyStorageProvider | Where-Object { $_.Name -eq $Ksp }) }
        )]
        [String]
        $Ksp = "Microsoft Software Key Storage Provider",

        # Specifies the Algorithm to be used when creating the Key Pair.
        # Defaults to "RSA".
        [Parameter(Mandatory = $False)]
        [ValidateSet(
            "RSA",
            "ECDSA_P256",
            "ECDSA_P384",
            "ECDSA_P521",
            "ECDH_P256",
            "ECDH_P384",
            "ECDH_P521",
            "ML-DSA:44",
            "ML-DSA:65",
            "ML-DSA:87"
        )]
        [String]
        $KeyAlgorithm = "RSA",

        # Specifies the Key Length for the Key pair of the Certificate.
        # Gets applied only when KeyAlgorithm is "RSA".
        # Defaults to 3072 Bits.
        [Alias("KeySize")]
        [Parameter(Mandatory = $False)]
        [ValidateSet(512, 1024, 2048, 3072, 4096, 8192)]
        [Int]
        $KeyLength = 3072,

        # Specifies if the Private Key of the Certificate shall be marked as exportable.
        # Defaults to the Key being not marked as exportable.
        [Alias("Exportable")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $PrivateKeyExportable = $False,

        # Forces the connection to use SSL Encryption. Not necessary from a security perspective, as the SCEP Message's
        # confidential partsd are encrypted with the NDES RA Certificates anyway.
        [Alias("SSL")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $UseSSL = $False,

        # Specifies the Network Port of the SCEP Server to be used.
        # Only necessary if your SCEP Server is running on a non-default Port for some reason.
        # Defaults to Port 80 without SSL and 443 with SSL.
        [Parameter(Mandatory = $False)]
        [ValidateRange(1, 65535)]
        [Int]
        $Port,

        # Specifies if the Certificate Submission shall be done with HTTP "GET" or "POST".
        # Defaults to "POST".
        [Parameter(Mandatory = $False)]
        [ValidateSet("GET", "POST")]
        [String]
        $Method = "POST",

        # Specifies the Path of the SCEP Endpoint on the Server, without "/pkiclient.exe".
        # Defaults to "certsrv/mscep/mscep.dll", the Path NDES uses.
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [String]
        $Suffix = "certsrv/mscep/mscep.dll",

        # Specifies the Root CA Certificate to use when the SCEP Server does not return it with its CA Certificates.
        # Must be self-issued.
        [Parameter(Mandatory = $False)]
        [ValidateScript({ $_.Subject -eq $_.Issuer })]
        [System.Security.Cryptography.X509Certificates.X509Certificate]
        $RootCaCert,

        # Specifies the Capabilities of the SCEP Server instead of asking the Server for them (GetCACaps).
        [ValidateSet(
            "POSTPKIOperation",
            "Renewal",
            "SHA-512",
            "SHA-256",
            "SHA-1",
            "AES",
            "DES3")]
        [String[]]
        $CaCapabilites
    )

    begin {

        # This hides the Status Indicators of the Invoke-WebRequest Calls later on
        $ProgressPreference = "SilentlyContinue"

        # Stay unset when the Server cannot be reached; process checks them before going on
        $GetCACaps = $null
        $Pkcs7CaCert = $null

        # Assembling the Configuration String, which is the SCEP URL in this Case
        if ($UseSSL)
        { $Protocol = "https" }
        else
        { $Protocol = "http" }

        if ($Port)
        { $PortString = ":$($Port)" }
        else
        { $PortString = [String]::Empty }

        $ConfigString = "$($Protocol)://$($ComputerName)$($PortString)/$($Suffix)/pkiclient.exe"

        Write-Verbose -Message "Configuration String: $ConfigString"

        # SCEP GetCACaps Operation
        if ($CaCapabilites) {
            $GetCACaps = $CaCapabilites -join [Environment]::NewLine
        } else {
            try {
                $GetCACaps = (Invoke-WebRequest -Uri "$($ConfigString)?operation=GetCACaps" -UseBasicParsing).Content
            } catch {
                Write-Error -Message $PSItem.Exception.Message
                return
            }
        }

        # SCEP GetCACert Operation
        try {
            $GetCACert = (Invoke-WebRequest -Uri "$($ConfigString)?operation=GetCACert" -UseBasicParsing).Content

            # Decoding the CMS (PKCS#7 Message that was returned from the SCEP Server)
            $Pkcs7CaCert = New-Object -TypeName Security.Cryptography.Pkcs.SignedCms
            $Pkcs7CaCert.Decode($GetCACert)
        } catch {
            Write-Error -Message $PSItem.Exception.Message
            return
        }

    }

    process {

        # Skip pipeline processing if the preparation steps failed
        if (-not $GetCACaps) { return }
        if ($null -eq $Pkcs7CaCert -or -not $Pkcs7CaCert.Certificates) { return }

        # Only some code paths create these COM objects; the clean-up at the end releases whichever exist
        $SubjectDnObject = $null
        $SubjectAlternativeNamesExtension = $null
        $Sans = $null
        $SignerCertificate = $null

        # Ensuring we work with Elevation when messing with the Computer Certificate Store
        # As we want to inherit Key Settings from the Signing Certificate, we must also check its Certificate Store
        if ($MachineContext.IsPresent -or ($SigningCert -and ($SigningCert.PSParentPath -match "Machine"))) {

            if (-not (
                    [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
                ).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
                Write-Error -Message ("This must be run with Elevation (Run as Administrator) " +
                    "when using the Machine Context!")
                return
            }
        }

        $CertificateRequestPkcs10 = New-Object -ComObject "X509Enrollment.CX509CertificateRequestPkcs10"

        # Determining if we create an entirely new Certificate Request or inherit Settings from an old one
        if ($SigningCert) {

            # Certificate Renewal Request

            if ($GetCACaps -match "Renewal") {

                $InheritOptions = $X509RequestInheritOptions.InheritDefault
                $InheritOptions += $X509RequestInheritOptions.InheritSubjectAltNameFlag
                $InheritOptions += $X509RequestInheritOptions.InheritExtensionsFlag
                $InheritOptions += $X509RequestInheritOptions.InheritSubjectFlag

                $CertificateRequestPkcs10.InitializeFromCertificate(
                    [int]($SigningCert.PSParentPath -match "Machine") + 1,
                    [Convert]::ToBase64String($SigningCert.RawData),
                    $EncodingType.XCN_CRYPT_STRING_BASE64,
                    $InheritOptions
                )

                $CertificateRequestPkcs10.PrivateKey.Length = $KeyLength
                $CertificateRequestPkcs10.PrivateKey.ExportPolicy = [int]($PrivateKeyExportable.IsPresent)
                $CertificateRequestPkcs10.PrivateKey.ProviderName = $Ksp

                <#
                    RFC 8894
                    A client that is performing certificate renewal as per Appendix D
                    SHOULD send an empty challenge password (i.e. use the empty string as
                    the challenge password) but MAY send the originally distributed
                    challenge password in the challengePassword attribute.
                #>
                $CertificateRequestPkcs10.ChallengePassword = [String]::Empty

            } else {
                Write-Error -Message "The Server does not support Renewal!"
                return
            }

        } else {

            # New Certificate Request

            if ((-not $Dns) -and (-not $Upn) -and (-not $Email) -and (-not $IP) -and (-not $Subject)) {
                Write-Error -Message ("You must provide an Identity, " +
                    "either in Form ob a Subject or Subject Alternative Name!")
                return
            }

            $PrivateKey = New-Object -ComObject X509Enrollment.CX509PrivateKey
            $PrivateKey.ProviderName = $Ksp
            $PrivateKey.MachineContext = [int]($MachineContext.IsPresent)
            $PrivateKey.ExportPolicy = [int]($PrivateKeyExportable.IsPresent)

            if ($KeyAlgorithm -ne "RSA") {

                $Algorithm = New-Object -ComObject X509Enrollment.CObjectId

                $Algorithm.InitializeFromAlgorithmName(
                    $ObjectIdGroupId.XCN_CRYPT_PUBKEY_ALG_OID_GROUP_ID,
                    $ObjectIdPublicKeyFlags.XCN_CRYPT_OID_INFO_PUBKEY_ANY,
                    $AlgorithmFlags.AlgorithmFlagsNone,
                    $KeyAlgorithm
                )

                $PrivateKey.Algorithm = $Algorithm

                [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($Algorithm))
            }

            # Key Length is only relevant when Key Type is "RSA"
            if ($KeyAlgorithm -eq "RSA") {
                $PrivateKey.Length = $KeyLength
            }

            try {
                $PrivateKey.Create()
            } catch {
                [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($PrivateKey))
                Write-Error -Message $PSItem.Exception.Message
                return
            }

            $CertificateRequestPkcs10.InitializeFromPrivateKey(
                [int]($MachineContext.IsPresent) + 1,
                $PrivateKey,
                [String]::Empty
            )

            try {
                # To Do: implement Validation of the Subject RDN
                $SubjectDnObject = New-Object -ComObject "X509Enrollment.CX500DistinguishedName"
                $SubjectDnObject.Encode($Subject)
                $CertificateRequestPkcs10.Subject = $SubjectDnObject
            } catch {
                Write-Error -Message "Invalid Subject DN supplied!"
                return
            }

            # Set the Subject Alternative Names Extension if specified as Argument
            if ($Upn -or $Email -or $Dns -or $IP) {

                $SubjectAlternativeNamesExtension = New-Object -ComObject X509Enrollment.CX509ExtensionAlternativeNames
                $Sans = New-Object -ComObject X509Enrollment.CAlternativeNames

                foreach ($Entry in $Upn) {

                    $AlternativeNameObject = New-Object -ComObject X509Enrollment.CAlternativeName
                    $AlternativeNameObject.InitializeFromString(
                        $AlternativeNameType.XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME,
                        $Entry
                    )
                    $Sans.Add($AlternativeNameObject)
                    [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($AlternativeNameObject))

                }

                foreach ($Entry in $Email) {

                    $AlternativeNameObject = New-Object -ComObject X509Enrollment.CAlternativeName
                    $AlternativeNameObject.InitializeFromString(
                        $AlternativeNameType.XCN_CERT_ALT_NAME_RFC822_NAME,
                        $Entry
                    )
                    $Sans.Add($AlternativeNameObject)
                    [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($AlternativeNameObject))

                }

                foreach ($Entry in $Dns) {

                    $AlternativeNameObject = New-Object -ComObject X509Enrollment.CAlternativeName
                    $AlternativeNameObject.InitializeFromString(
                        $AlternativeNameType.XCN_CERT_ALT_NAME_DNS_NAME,
                        $Entry
                    )
                    $Sans.Add($AlternativeNameObject)
                    [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($AlternativeNameObject))

                }

                foreach ($Entry in $IP) {

                    $AlternativeNameObject = New-Object -ComObject X509Enrollment.CAlternativeName
                    $AlternativeNameObject.InitializeFromRawData(
                        $AlternativeNameType.XCN_CERT_ALT_NAME_IP_ADDRESS,
                        $EncodingType.XCN_CRYPT_STRING_BASE64,
                        [Convert]::ToBase64String($Entry.GetAddressBytes())
                    )
                    $Sans.Add($AlternativeNameObject)
                    [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($AlternativeNameObject))

                }

                $SubjectAlternativeNamesExtension.Critical = $True
                $SubjectAlternativeNamesExtension.InitializeEncode($Sans)

                # Adding the Extension to the Certificate
                $CertificateRequestPkcs10.X509Extensions.Add($SubjectAlternativeNamesExtension)

            }

            $X509Extensions = @{}

            if ($CertificateTemplate) {
                $X509Extensions.Add(
                    $Oid.szOID_CERTIFICATE_TEMPLATE,
                    $(New-TemplateExtension -ObjectIdentifier $CertificateTemplate)
                )
            }

            if ($KeyUsage) {
                $X509Extensions.Add($Oid.szOID_KEY_USAGE, $(New-KeyUsageExtension -KeyUsage $KeyUsage))
            }

            if ($Eku) {
                $X509Extensions.Add($Oid.XCN_OID_ENHANCED_KEY_USAGE, $(New-ExtendedKeyUsageExtension -Eku $Eku))
            }

            if ($AppPolicy) {
                $X509Extensions.Add(
                    $Oid.szOID_APPLICATION_CERT_POLICIES,
                    $(New-ApplicationPoliciesExtension -ApplicationPolicies $AppPolicy)
                )
            }

            if ($IssuancePolicy) {
                $X509Extensions.Add(
                    $Oid.szOID_CERT_POLICIES,
                    $(New-IssuancePoliciesExtension -IssuancePolicies $IssuancePolicy)
                )
            }

            if ($Smime) {
                $X509Extensions.Add($Oid.SmimeCapabilities, $(New-SmimeCapabilitiesExtension -Smime $Smime))
            }

            if ($Sid) {
                $X509Extensions.Add($Oid.szOID_NTDS_CA_SECURITY_EXT, $(New-SidExtension -Sid $Sid))
            }

            $X509Extensions.GetEnumerator() | ForEach-Object -Process {

                $X509Extension = New-Object -ComObject X509Enrollment.CX509Extension
                $X509ExtensionOid = New-Object -ComObject X509Enrollment.CObjectId

                try {
                    $X509ExtensionOid.InitializeFromValue($_.Key)
                    $X509Extension.Critical = $False
                    $X509Extension.Initialize($X509ExtensionOid, $EncodingType.XCN_CRYPT_STRING_BASE64, $_.Value)
                    $CertificateRequestPkcs10.X509Extensions.Add($X509Extension)
                } finally {
                    $X509Extension | Unregister-ComObject
                    $X509ExtensionOid | Unregister-ComObject
                }
            }

            if ($ChallengePassword) {
                <#
                    RFC 8894
                    PKCS#10 [RFC2986] specifies a PKCS#9 [RFC2985] challengePassword
                    attribute to be sent as part of the enrollment request.  Inclusion of
                    the challengePassword by the SCEP client is OPTIONAL and allows for
                    unauthenticated authorization of enrollment requests.
                #>
                $CertificateRequestPkcs10.ChallengePassword = $ChallengePassword
            }

        }

        <#
            Identify the Root CA Certificate that was delivered with the Chain
            A certificate is self-issued if the same DN appears in the subject and issuer fields
        #>
        if ($null -eq $RootCaCert) {
            $RootCaCert = $Pkcs7CaCert.Certificates | Where-Object { $_.Subject -eq $_.Issuer }
            if ($null -eq $RootCaCert) {
                Write-Error -Message ("The SCEP Server returned no self-issued Root CA Certificate. " +
                    "Specify it with -RootCaCert.")
                return
            }
        } else {
            # This is a workaround for the case where the SCEP server doesnt provide the Root CA certificate. In this
            # case we must fool the Microsoft API and inject the user-provided one.
            $CertificateCollection = $Pkcs7CaCert.Certificates
            [void]$CertificateCollection.Add(
                [System.Security.Cryptography.X509Certificates.X509Certificate2]::New($RootCaCert.RawData))
            $GetCACert = $CertificateCollection.Export(5)
        }

        # Initialize the IX509SCEPEnrollment Interface
        $SCEPEnrollmentInterface = New-Object -ComObject "X509Enrollment.CX509SCEPEnrollment"

        # Let's try to build a SCEP Enrollment Message now...
        try {

            $SCEPEnrollmentInterface.Initialize(
                $CertificateRequestPkcs10,
                (Get-Hash -Bytes $RootCaCert.RawData -HashAlgorithm "MD5"),
                $EncodingType.XCN_CRYPT_STRING_HEX,
                [Convert]::ToBase64String($GetCACert),
                $EncodingType.XCN_CRYPT_STRING_BASE64
            )

        } catch {
            Write-Error -Message $PSItem.Exception.Message
            return
        }

        # Sets the preferred hash and encryption algorithms for the request.
        # If you do not set this property, then the default hash and encryption algorithms will be used.
        $SCEPEnrollmentInterface.ServerCapabilities = $GetCACaps

        <#
            RFC 8894
            If the requester does not have an appropriate existing
            certificate, then a locally generated self-signed certificate
            MUST be used instead.  The self-signed certificate MUST use the
            same subject name as in the PKCS#10 request.

            To create a renewal request, you must set this property prior to calling the CreateRequestMessage method.
            Otherwise, the CreateRequestMessage method will create a new request and generate a self-signed certificate
            using the same private key as the inner PKCSV10 reqeust.
        #>
        if ($SigningCert) {

            $SignerCertificate = New-Object -ComObject X509Enrollment.CSignerCertificate

            $SignerCertificate.Initialize(
                [int]($SigningCert.PSParentPath -match "Machine"),
                $X509PrivateKeyVerify.VerifyNone, # We did this already during Parameter Validation
                $EncodingType.XCN_CRYPT_STRING_BASE64,
                [Convert]::ToBase64String($SigningCert.RawData)
            )
            $SCEPEnrollmentInterface.SignerCertificate = $SignerCertificate
        }

        # Building the PKCS7 Message for the SCEP Enrollment
        $SCEPRequestMessage = $SCEPEnrollmentInterface.CreateRequestMessage(
            $EncodingType.XCN_CRYPT_STRING_BASE64
        )

        # Submission to the SCEP Server
        try {

            if ($Method -eq "POST") {

                if ($GetCACaps -match "POSTPKIOperation") {
                    $SCEPResponse = Invoke-WebRequest `
                        -Body ([Convert]::FromBase64String($SCEPRequestMessage)) `
                        -Method 'POST' `
                        -Uri "$($ConfigString)?operation=PKIOperation" `
                        -Headers @{'Content-Type' = 'application/x-pki-message' } `
                        -UseBasicParsing
                } else {
                    Write-Warning -Message ("The Server indicates that it doesnt support the 'POST' Method. " +
                        "Falling back to 'GET'.")
                    $Method = "GET"
                }
            }

            if ($Method -eq "GET") {
                $SCEPResponse = Invoke-WebRequest `
                    -Method 'GET' `
                    -Uri ("$($ConfigString)?operation=PKIOperation&message=" +
                    "$([uri]::EscapeDataString($SCEPRequestMessage))") `
                    -Headers @{'Content-Type' = 'application/x-pki-message' } `
                    -UseBasicParsing
            }

            $SCEPResponse = [Convert]::ToBase64String($ScepResponse.Content)

        } catch {
            Write-Error -Message $PSItem.Exception.Message
            return
        }

        try {

            # Process a response message and return the disposition of the message.
            $Disposition = $SCEPEnrollmentInterface.ProcessResponseMessage(
                $SCEPResponse,
                $EncodingType.XCN_CRYPT_STRING_BASE64
            )

            switch ($Disposition) {

                $X509SCEPDisposition.SCEPDispositionFailure {

                    $ErrorMessage = ''
                    $ErrorMessage += "The SCEP Server rejected the Certificate Request!`n"

                    $FailInfoCode = $SCEPEnrollmentInterface.FailInfo()
                    $FailInfo = ($SCEPFailInfo | Where-Object { $_.Code -eq $FailInfoCode })

                    # A failInfo that RFC 8894 does not define has no entry to describe it
                    if ($null -ne $FailInfo) {
                        $ErrorMessage += ("SCEP Failure Information: " +
                            "$($FailInfo.Message) ($($FailInfo.Code)) $($FailInfo.Description)`n")
                    } else {
                        $ErrorMessage += "SCEP Failure Information: unknown ($FailInfoCode)`n"
                    }
                    $ErrorMessage += ("Additional Information returned by the Server: " +
                        "$($SCEPEnrollmentInterface.Status().Text)`n")

                    if ($SCEPEnrollmentInterface.Status().Text -match $NDESErrorCode.CERT_E_WRONG_USAGE) {
                        $ErrorMessage += "Possible reason(s): The Challenge Password has been used already."
                    }

                    if ($SCEPEnrollmentInterface.Status().Text -match $NDESErrorCode.TRUST_E_CERT_SIGNATURE) {
                        $ErrorMessage += ("Possible reason(s): " +
                            "The SCEP Server requires a Challenge Password but none was supplied.")
                    }

                    if ($SCEPEnrollmentInterface.Status().Text -match $NDESErrorCode.ERROR_NOT_FOUND) {
                        $ErrorMessage += ("Possible reason(s): " +
                            "The Challenge Password supplied is unknown to the SCEP Server, " +
                            "or it has been used already.")
                    }

                    if ($SCEPEnrollmentInterface.Status().Text -match $NDESErrorCode.CERTSRV_E_BAD_REQUESTSUBJECT) {
                        $ErrorMessage += ("Possible reason(s): " +
                            "The CA denied your request because an invalid Subject was requested.")
                    }

                    if ($SCEPEnrollmentInterface.Status().Text -match $NDESErrorCode.RPC_S_SERVER_UNAVAILABLE) {
                        $ErrorMessage += ("Possible reason(s): " +
                            "The SCEP Server was unable to contact the Certification Authority.")
                    }

                    Write-Error -Message $ErrorMessage

                }

                $X509SCEPDisposition.SCEPDispositionPending {
                    Write-Warning -Message ("The Enrollment was successful with Status ScepDispositionPending, " +
                        "which is not yet implemented!")
                }

                $X509SCEPDisposition.SCEPDispositionPendingChallenge {
                    Write-Warning -Message ("The Enrollment was successful with Status " +
                        "ScepDispositionPendingChallenge, which is not yet implemented!")
                }

                $X509SCEPDisposition.SCEPDispositionUnknown {
                    Write-Error -Message "The Enrollment failed for an unknown Reason."
                }

                $X509SCEPDisposition.SCEPDispositionSuccess {

                    # We load the Certificate into an X509Certificate2 Object
                    $CertificateObject = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                        [Convert]::FromBase64String(
                            $SCEPEnrollmentInterface.Certificate($EncodingType.XCN_CRYPT_STRING_BASE64)))

                    # Return the resulting Certificate
                    if ($MachineContext.IsPresent -or
                        ($SigningCert -and ($SigningCert.PSParentPath -match "Machine"))) {
                        Get-ChildItem -Path "Cert:\LocalMachine\My\$($CertificateObject.Thumbprint)"
                    } else {
                        Get-ChildItem -Path "Cert:\CurrentUser\My\$($CertificateObject.Thumbprint)"
                    }
                }

            }

        } catch {
            Write-Error -Message $PSItem.Exception.Message
            return
        }

        # Cleaning up the COM Objects, avoiding any User Errors to be reported
        $CertificateRequestPkcs10,
        $SubjectDnObject,
        $SubjectAlternativeNamesExtension,
        $Sans,
        $SCEPEnrollmentInterface,
        $SignerCertificate | ForEach-Object -Process {

            # Only the objects this run created are set: the others are still $null.
            if ($null -ne $_) {
                try {
                    [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($_))
                } catch {
                    # The enrollment has already succeeded or been reported by now. A COM reference that cannot be
                    # released is left to the garbage collector rather than turned into an error for the caller.
                    Write-Verbose -Message "Could not release a COM object: $($PSItem.Exception.Message)"
                }
            }
        }
    }

    end {}
}
