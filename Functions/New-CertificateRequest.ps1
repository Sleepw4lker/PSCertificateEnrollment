function New-CertificateRequest {
    <#
    .SYNOPSIS
    Creates a new Certificate Signing Request (CSR) based on the given Parameters.
    The CSR can directly be signed by a given Signing Certificate.
    Can also be used to create self-signed Certificates.

    .OUTPUTS
    System.String or System.Security.Cryptography.X509Certificates.X509Certificate.
    Either the BASE64-encoded Certificate Signing Request, or the Certificate as an Object.

    .EXAMPLE
    New-CertificateRequest -Subject "CN=www.demo.org" -Dns "www.demo.org" -KeyAlgorithm ECDSA_P256

    Creates a Certificate Signing Request (CSR) with an ECDSA Key and returns it BASE64-encoded.

    .EXAMPLE
    New-CertificateRequest -MachineContext -KeyLength 3072 -Subject "CN=dc01.mydomain.local" -Dns "dc01.mydomain.local"

    Creates a Certificate Signing Request (CSR) with a 3072 Bit RSA Key in the Machine Context.

    .EXAMPLE
    New-CertificateRequest -Subject "CN=My-Responder" -Eku "OCSPSigning" -Aki "060DDD83737C311EDA5E5B677D8C4D663ED5C5BF"

    Creates a Certificate Signing Request (CSR) for an OCSP Responder, asking the CA to sign it with the Key that the
    Authority Key Identifier names.

    .EXAMPLE
    $Root = New-CertificateRequest -CA -Subject "CN=Root CA" -SelfSign
    $Sub = New-CertificateRequest -CA -Subject "CN=Sub CA" -SigningCert $Root -PathLength 0
    New-CertificateRequest -Eku "ServerAuthentication" -Subject "CN=www.demo.org" -Dns "www.demo.org" -SigningCert $Sub

    Creates a self-signed Root CA Certificate, a Sub CA Certificate signed by it, and a Web Server Certificate signed by
    the Sub CA.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.String], [System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param (
        # By default, the Key for Certificate Request gets created in the current User's Context.
        # By specifying this Parameter, it will be created as a Machine Key.
        # You must execute the Command with Elevation (Run as Administrator) then.
        [Alias("Machine")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $MachineContext,

        # Specifies the Subject DN for the Certificate.
        # May be left empty if you specify a DnsName, Upn or IP instead.
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [String]
        $Subject,

        # Specifies the Object Identifier of a Certificate Template to be written into the Certificate Template
        # Information Extension.
        [Parameter(Mandatory = $False)]
        [ValidatePattern("^([0-2])((\.0)|(\.[1-9][0-9]*))*$")]
        [String]
        $CertificateTemplate,

        # Specifies or or more Enhanced Key Usage to be included in the Certificate Request.
        # They get identified by their Friendly Name.
        # Especially useful when creating a Certificate with the Cmdlet.
        [Alias("EnhancedKeyUsage")]
        [Parameter(Mandatory = $False)]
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
        [Parameter(Mandatory = $False)]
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
        [Parameter(Mandatory = $False)]
        [ValidatePattern("^([0-2])((\.0)|(\.[1-9][0-9]*))*$")]
        [String[]]
        $IssuancePolicy,

        # Specifies one or more DNS Names to be written into the Subject Alternative Name (SAN) Extension of the
        # Certificate Request.
        # May be left Empty if you specify a Subject, Upn, Email or IP instead.
        [Alias("DnsName")]
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
                $_ | ForEach-Object -Process {
                    [System.Uri]::CheckHostName($_) -eq [System.UriHostnameType]::Dns
                }
            })]
        [String[]]
        $Dns,

        # Specifies one or more URIs to be written into the Subject Alternative Name (SAN) Extension of the Certificate
        # Request.
        [Alias("UniformResourceIdentifier")]
        [Alias("Url")]
        [ValidateNotNullOrEmpty()]
        [System.Uri[]]
        $Uri,

        # Specifies one or more User Principal Names to be written into the Subject Alternative Name (SAN) Extension of
        # the Certificate Request.
        # May be left Empty if you specify a Subject, DnsName, Email or IP instead.
        [Alias("UserPrincipalName")]
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [mailaddress[]]
        $Upn,

        # Specifies one or more E-Mail addresses (RFC 822) to be written into the Subject Alternative Name (SAN)
        # Extension of the Certificate Request.
        # May be left Empty if you specify a Subject, DnsName, Upn or IP instead.
        [Alias("RFC822Name")]
        [Alias("E-Mail")]
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [mailaddress[]]
        $Email,

        # Specifies or more IP Addresses to be written into the Subject Alternative Name (SAN) Extension of the
        # Certificate Request.
        # May be left Empty if you specify a Subject, DnsName, Email or Upn instead.
        [Alias("IPAddress")]
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [System.Net.IPAddress[]]
        $IP,

        # Specifies the S/MIME Capabilities the requestor supports.
        [Alias("SmimeCapabilities")]
        [Parameter(Mandatory = $False)]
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

        # Specifies a Security Identifier to be written into the szOID_NTDS_CA_SECURITY_EXT Extension of the
        # Certificate Request.
        [Alias("SecurityIdentifier")]
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern("^S-1-5-21-[0-9]*-[0-9]*-[0-9]*-[0-9]*$")]
        [String]
        $Sid,

        # Specifies the Authority Key Identifier Attribute to be included in the Request.
        # If supported by the CA, it will sign the Certificate Request with the specified Key instead of the default
        # one.
        # This is especially useful for creating OCSP Certificate Requests.
        [Alias("AuthorityKeyIdentifier")]
        [Parameter(Mandatory = $False)]
        [ValidatePattern("^[0-9a-fA-F]{40}$")]
        [String]
        $Aki,

        # Specifies one or more URLs to be included in the CRL Distribution Points Extension.
        # Especially useful when creating a Certificate with the Cmdlet.
        [Alias("CrlDistributionPoint")]
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [String[]]
        $Cdp, # ValidateNotNullOrEmpty: anyone has a http and ldap regex?

        # Specifies one or more URLs to be included in the Authority Information Access Extension.
        # Especially useful when creating a Certificate with the Cmdlet.
        [Alias("AuthorityInformationAccess")]
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [String[]]
        $Aia, # ValidateNotNullOrEmpty: anyone has a http and ldap regex?

        # Specified the Key Usage of the Certificate.
        # This usually gets overwritten by the CA, therefore this is intended for creating a Certificate.
        # Default is DigitalSignature for Leaf Certificates and keyCertSign plus keyCrlSign for CA Certificates.
        [Parameter(Mandatory = $False)]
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
        $KeyUsage = "DigitalSignature",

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

        # Specifies the Signing Certificate used to sign the Certificate Request and thus creating a certificate.
        [Parameter(Mandatory = $False)]
        [ValidateScript({
                # Read from a certificate store: one built in memory has no PSParentPath at all
                ($_.HasPrivateKey) -and ($_.PSObject.Properties['PSParentPath']) -and ($null -ne $_.PSParentPath)
            })]
        [Security.Cryptography.X509Certificates.X509Certificate2]
        $SigningCert,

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

        # Specifies the Hash Algorithm that is being used to sign the Certificate Request or the Certificate.
        # Defaults to SHA-256.
        [Alias("Hash")]
        [Alias("HashAlgorithm")]
        [Parameter(Mandatory = $False)]
        [ValidateSet("SHA1", "SHA256", "SHA384", "SHA512")]
        [String]
        $SignatureHashAlgorithm = "SHA256",

        # Instructs the CmdLet to include the bits relevant to a CA Certificate.
        [Parameter(Mandatory = $False)]
        [Switch]
        $CA = $False,

        # Specifies the Validity Period when creating a Certificate.
        # Defaults to "Years".
        [Parameter(Mandatory = $False)]
        [ValidateSet("Minutes", "Hours", "Days", "Weeks", "Months", "Years")]
        [String]
        $ValidityPeriod = "Years",

        # Specifies the Validity Period Unit when creating a Certificate.
        # Defaults to 1.
        [Parameter(Mandatory = $False)]
        [ValidateRange(1, 1000)]
        [Int]
        $ValidityPeriodUnits = 1,

        # Specifies the Clock Skew to use when creating a Certificate.
        # Defaults to 10 (Minutes).
        [Parameter(Mandatory = $False)]
        [ValidateRange(0, 1440)]
        [Int]
        $ClockSkew = 10, # ValidateRange: one day should be more than enough

        # Specifies the Serial Number to use when creating a Certificate.
        # Will use a random Serial Number if not specified.
        [Parameter(Mandatory = $False)]
        [ValidatePattern("^[0-9a-fA-F]{1,40}$")]
        [String]
        $SerialNumber,

        # Specifies the Subject Encoding to be used.
        # Defaults to PrintableString.
        [Parameter(Mandatory = $False)]
        [ValidateSet("PrintableString", "utf8")]
        [String]
        $SubjectEncoding = "PrintableString",

        # Specifies the Path Length Constraint to be used when creating a CA Certificate.
        # Defaults to none.
        [Parameter(Mandatory = $False)]
        [ValidateRange(-1, 16)]
        [Int]
        $PathLength = -1, # -1 means none

        # Instructs the Cmdlet to Self-Sign the request, thus creating a Certificate.
        [Parameter(Mandatory = $False)]
        [Switch]
        $SelfSign,

        # Adds the id-pkix-ocsp-nocheck extension to the certificate request.
        [Parameter(Mandatory = $False)]
        [Switch]
        $OcspNoRevocationCheck
    )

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

        if ((-not $Dns) -and (-not $Uri) -and (-not $Upn) -and (-not $Email) -and (-not $IP) -and (-not $Subject)) {
            Write-Error -Message ("You must provide an Identity, " +
                "either in Form ob a Subject or Subject Alternative Name!")
            return
        }

        # The key, and for -SelfSign or -SigningCert the certificate, land in a certificate store
        $Target = if ($Subject) { $Subject } else { (@($Dns) + @($Upn) + @($Email) + @($IP) + @($Uri)) -join ', ' }
        $Action = if ($SelfSign.IsPresent -or $SigningCert) {
            "Create a key pair in $Ksp and a certificate"
        } else {
            "Create a key pair in $Ksp and a certificate request"
        }
        if ($PSCmdlet.ShouldProcess($Target, $Action)) {

            # Only a request signed by -SigningCert creates these two; the clean-up at the end releases them all
            $SignerCertificate = $null
            $IssuerDnObject = $null

            # We first create the Private Key
            # Setting the Provider Attribute on the CertRequest Object afterwards seems not to work with Key Storage
            # Providers...why?
            $PrivateKey = New-Object -ComObject X509Enrollment.CX509PrivateKey

            $PrivateKey.ProviderName = $Ksp
            $PrivateKey.MachineContext = [int]($MachineContext.IsPresent)
            $PrivateKey.ExportPolicy = [int]($PrivateKeyExportable.IsPresent)

            if ($False -eq (Get-KeyStorageProvider | Where-Object { $_.Name -eq $Ksp }).LegacyCsp) {

                # The intended use is not identified. This value is set if the provider that supports the key is a
                # Cryptography API: Next Generation (CNG) key storage provider (KSP).
                $PrivateKey.KeySpec = $X509KeySpec.XCN_AT_NONE

            } else {

                # A Legacy CSP is being used

                # The key can be used for signing.
                $PrivateKey.KeySpec = $X509KeySpec.XCN_AT_SIGNATURE

                if (-not $CA.IsPresent) {

                    $KeyUsage | ForEach-Object -Process {

                        if ($_ -in ("KeyEncipherment", "KeyAgreement", "DataEncipherment", "EncipherOnly")) {

                            # The key can be used to encrypt (including key exchange) or sign depending on the
                            # algorithm. For RSA algorithms, if this value is set, the key can be used for both signing
                            # and encryption. For other algorithms, signing may not be supported. Further, only
                            # encryption for key exchange may be supported.
                            $PrivateKey.KeySpec = $X509KeySpec.XCN_AT_KEYEXCHANGE
                        }
                    }
                }
            }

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

            # Begin Assembling the Certificate Signing Request
            if (($SelfSign.IsPresent) -or ($SigningCert)) {
                # Enables you to create a certificate directly without applying to a certification authority (CA).
                $CertificateRequestPkcs10 = New-Object -ComObject X509Enrollment.CX509CertificateRequestCertificate
            } else {
                # Represents a PKCS #10 certificate request. A PKCS #10 request can be sent directly to a CA,
                # or it can be wrapped by a PKCS #7 or CMC request.
                $CertificateRequestPkcs10 = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10
            }

            $CertificateRequestPkcs10.InitializeFromPrivateKey(
                [int]($MachineContext.IsPresent) + 1, $PrivateKey, [String]::Empty)

            # Determine if we shall encode Subject and Issuer in PrintableString
            # (Default for AD CS, non-default for CX509CertificateRequestCertificate) or UTF-8
            # This is required for matching with the CRL if you mess with a CA Key
            if ($SubjectEncoding -eq "PrintableString") {
                $SubjectEncodingFlag = $X500NameFlags.XCN_CERT_NAME_STR_DISABLE_UTF8_DIR_STR_FLAG
            } elseif ($SubjectEncoding -eq "utf8") {
                $SubjectEncodingFlag = $X500NameFlags.XCN_CERT_NAME_STR_FORCE_UTF8_DIR_STR_FLAG
            }

            # Set Certificate Subject Name
            try {
                $SubjectDnObject = New-Object -ComObject "X509Enrollment.CX500DistinguishedName"
                $SubjectDnObject.Encode(
                    $Subject,
                    $SubjectEncodingFlag
                )
                $CertificateRequestPkcs10.Subject = $SubjectDnObject
            } catch {
                [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($CertificateRequestPkcs10))
                [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($SubjectDnObject))
                [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($PrivateKey))
                Write-Error -Message "Invalid Subject Distinguished Name supplied!"
                return
            }

            if ($SelfSign.IsPresent) {
                $CertificateRequestPkcs10.Issuer = $SubjectDnObject
            }

            if ($SigningCert) {

                $SignerCertificate = New-Object -ComObject X509Enrollment.CSignerCertificate
                $SignerCertificate.Initialize(
                    [int]($SigningCert.PSParentPath -match "Machine"),
                    $X509PrivateKeyVerify.VerifyNone, # We did this already during Parameter Validation
                    $EncodingType.XCN_CRYPT_STRING_BASE64,
                    [Convert]::ToBase64String($SigningCert.RawData)
                )
                $CertificateRequestPkcs10.SignerCertificate = $SignerCertificate

                # If we have a Signing Certificate, we copy its Subject to the Target Certificates Issuer
                $IssuerDnObject = New-Object -ComObject X509Enrollment.CX500DistinguishedName

                # We must have the DN encoded as printableString instead of UTF-8, otherwise CRL verification will
                # fail
                # During certificate chain validation (from the end entity to a trusted root) the KeyId is used to
                # create the certificate chain and it works independently of the subject and issuer codification
                # (PrintableString or UTF8)
                # During revocation status validation, a binary comparison is made between the certificate issuer and
                # the CRL issuer,
                # so both fields must use the same codification in order to match (PrintableString or UTF8)
                $IssuerDnObject.Encode($SigningCert.Subject, $SubjectEncodingFlag)
                $CertificateRequestPkcs10.Issuer = $IssuerDnObject

            }

            # These apply to all cases where a Certificate will be generated instead of a Signing Request
            if (($SelfSign.IsPresent) -or ($SigningCert)) {

                # Validity Periods are always written into the Cert as Universal Time
                $Now = (Get-Date).ToUniversalTime()

                switch ($ValidityPeriod) {
                    "Minutes" { $NotAfter = $Now.AddMinutes($ValidityPeriodUnits) }
                    "Hours" { $NotAfter = $Now.AddHours($ValidityPeriodUnits) }
                    "Days" { $NotAfter = $Now.AddDays($ValidityPeriodUnits) }
                    "Weeks" { $NotAfter = $Now.AddDays(7 * $ValidityPeriodUnits) }
                    "Months" { $NotAfter = $Now.AddMonths($ValidityPeriodUnits) }
                    "Years" { $NotAfter = $Now.AddYears($ValidityPeriodUnits) }
                }

                # Backup $ClockSkew in Minutes (Default: 10) to avoid timing issues
                $CertificateRequestPkcs10.NotBefore = $Now.AddMinutes($ClockSkew * -1)
                $CertificateRequestPkcs10.NotAfter = $NotAfter.AddMinutes($ClockSkew)

                # Set Serial Number of the Certificate if specified as Argument, otherwise use a random SN
                if ($SerialNumber) {

                    $CertificateRequestPkcs10.SerialNumber.InvokeSet(
                        $(Convert-StringToCertificateSerialNumber -SerialNumber $SerialNumber),
                        $EncodingType.XCN_CRYPT_STRING_BASE64
                    )
                }
            }

            $X509Extensions = @{}

            # Set the Subject Alternative Names Extension if specified as Argument
            if ($Upn -or $Email -or $Dns -or $IP -or $Uri) {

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

                foreach ($Entry in $Uri) {

                    $AlternativeNameObject = New-Object -ComObject X509Enrollment.CAlternativeName
                    $AlternativeNameObject.InitializeFromString(
                        $AlternativeNameType.XCN_CERT_ALT_NAME_URL,
                        $Entry.ToString()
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

            if ($CA.IsPresent) {
                $KeyUsage = @("KeyCertSign", "CrlSign")

                # TODO: This should be critical
                $X509Extensions.Add(
                    $Oid.szOID_BASIC_CONSTRAINTS2,
                    $(New-BasicConstraintsExtension -IsCA -PathLength $PathLength)
                )
            }

            $X509Extensions.Add($Oid.szOID_KEY_USAGE, $(New-KeyUsageExtension -KeyUsage $KeyUsage))

            if ($CertificateTemplate) {
                $X509Extensions.Add(
                    $Oid.szOID_CERTIFICATE_TEMPLATE,
                    $(New-TemplateExtension -ObjectIdentifier $CertificateTemplate)
                )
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

            if ($Aki) {
                $X509Extensions.Add($Oid.szOID_AUTHORITY_KEY_IDENTIFIER2, $(New-AkiExtension -Aki $Aki))
            }

            if ($Sid) {
                $X509Extensions.Add($Oid.szOID_NTDS_CA_SECURITY_EXT, $(New-SidExtension -Sid $Sid))
            }

            if ($Cdp) {
                $X509Extensions.Add($Oid.XCN_OID_CRL_DIST_POINTS, $(New-CdpExtension -Url $Cdp))
            }

            if ($Aia) {
                $X509Extensions.Add($Oid.XCN_OID_AUTHORITY_INFO_ACCESS, $(New-AiaExtension -Url $Aia))
            }

            if ($OcspNoRevocationCheck) {
                $X509Extensions.Add($Oid.OcspNoRevocationCheck, $null)
            }

            $X509Extensions.GetEnumerator() | ForEach-Object -Process {

                $X509Extension = New-Object -ComObject X509Enrollment.CX509Extension
                $X509ExtensionOid = New-Object -ComObject X509Enrollment.CObjectId

                try {
                    $X509ExtensionOid.InitializeFromValue($_.Key)
                    $X509Extension.Critical = $False # TODO: Support Critical Extensions
                    $X509Extension.Initialize($X509ExtensionOid, $EncodingType.XCN_CRYPT_STRING_BASE64, $_.Value)
                    $CertificateRequestPkcs10.X509Extensions.Add($X509Extension)
                } finally {
                    $X509Extension | Unregister-ComObject
                    $X509ExtensionOid | Unregister-ComObject
                }
            }

            # Specifying the Hashing Algorithm to use for the Request / the Certificate
            $HashAlgorithmObject = New-Object -ComObject X509Enrollment.CObjectId
            $HashAlgorithmObject.InitializeFromAlgorithmName(
                $ObjectIdGroupId.XCN_CRYPT_HASH_ALG_OID_GROUP_ID,
                $ObjectIdPublicKeyFlags.XCN_CRYPT_OID_INFO_PUBKEY_ANY,
                $AlgorithmFlags.AlgorithmFlagsNone,
                $SignatureHashAlgorithm
            )
            $CertificateRequestPkcs10.HashAlgorithm = $HashAlgorithmObject

            $CertificateRequestPkcs10.Encode()

            # Building the Certificate Request
            $EnrollmentObject = New-Object -ComObject X509Enrollment.CX509Enrollment
            $EnrollmentObject.InitializeFromRequest($CertificateRequestPkcs10)
            $CertificateRequest = $EnrollmentObject.CreateRequest($EncodingType.XCN_CRYPT_STRING_BASE64REQUESTHEADER)

            # Either presenting the CSR, or signing ist as a Certificate
            if (($SelfSign.IsPresent) -or ($SigningCert)) {

                # Signing the Certificate
                $EnrollmentObject.InstallResponse(
                    $InstallResponseRestrictionFlags.AllowUntrustedCertificate,
                    $CertificateRequest,
                    $EncodingType.XCN_CRYPT_STRING_BASE64REQUESTHEADER,
                    [String]::Empty # No Password
                )

                # We load the Certificate into an X509Certificate2 Object so that we can call Certificate Properties
                $CertificateObject = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                    [Convert]::FromBase64String($EnrollmentObject.Certificate()))

                # Return the resulting Certificate
                if ($MachineContext.IsPresent) {
                    Get-ChildItem -Path "Cert:\LocalMachine\My\$($CertificateObject.Thumbprint)"
                } else {
                    Get-ChildItem -Path "Cert:\CurrentUser\My\$($CertificateObject.Thumbprint)"
                }

            } else {
                # Return the Certificate Signing Request
                $CertificateRequest
            }

            # Cleaning up the COM Objects, avoiding any User Errors to be reported
            $CertificateRequestPkcs10,
            $SubjectDnObject,
            $PrivateKey,
            $SignerCertificate,
            $IssuerDnObject,
            $HashAlgorithmObject,
            $EnrollmentObject | Unregister-ComObject
        }
    }

    end {}
}
