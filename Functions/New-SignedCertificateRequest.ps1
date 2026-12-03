function New-SignedCertificateRequest {
    <#
    .SYNOPSIS
    Appends a Signature to a PKCS#10 Certificate Request by putting it into a signed PKCS#7 Message

    .OUTPUTS
    BASE64-encoded PKCS#7 Certificate Request containing the signed PKCS#10 Certificate request

    .EXAMPLE
    $SigningCert = Get-ChildItem -Path Cert:\CurrentUser\My\85CF977C7E32CE808E9D92C61FDB9A43437DC4A2
    New-CertificateRequest -Subject "CN=Test" | New-SignedCertificateRequest -SigningCert $SigningCert

    Signs a previously created Certificate Signing Request with an Enrollment Agent Certificate.

    .EXAMPLE
    $SigningCert = Get-ChildItem -Path Cert:\CurrentUser\My\85CF977C7E32CE808E9D92C61FDB9A43437DC4A2
    New-CertificateRequest -Subject "CN=Test" |
        New-SignedCertificateRequest -SigningCert $SigningCert -RequesterName "MYDOMAIN\User"

    Signs a Certificate Signing Request for an Enroll on Behalf of (EOBO) Request for the given User.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.String])]
    param (

        # Takes a BASE64 encoded PKCS#10 Certificate Request
        [Parameter(
            Mandatory = $True,
            ValuefromPipeline = $True
        )]
        [ValidateNotNullOrEmpty()]
        [String]
        $CertificateRequest,

        # Takes a Signing Certificate in form of an X509Certificate2 Object
        [Parameter(Mandatory = $True)]
        [ValidateScript({
                # Read from a certificate store: one built in memory has no PSParentPath at all
                ($_.HasPrivateKey) -and ($_.PSObject.Properties['PSParentPath']) -and ($null -ne $_.PSParentPath)
            })]
        [Security.Cryptography.X509Certificates.X509Certificate2]
        $SigningCert,

        # Specifies the Hash Algorithm that is being used to sign the Certificate Request or the Certificate.
        # Defaults to SHA-256.
        [Alias("Hash")]
        [Parameter(Mandatory = $False)]
        [ValidateSet("SHA1", "SHA256", "SHA384", "SHA512")]
        [String]
        $SignatureHashAlgorithm = "SHA256",

        # Optional Parameter to include a Requester Name in Form of DOMAIN\Username here
        # This effectively makes it an Enroll on Behalf of (EOBO) Request
        [Parameter(Mandatory = $False)]
        [ValidatePattern("^.*(\\|/)")]
        [String]
        $RequesterName

    )

    process {
        if ($PSCmdlet.ShouldProcess($SigningCert.Subject, 'Sign the certificate request')) {

            # Signing a Certificate Request means wrapping the PKCS10 request inside a PKCS7 request.
            # New objects for every request: CertEnroll request objects can only be initialized once.
            $CertRequestPkcs10 = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10
            $CertRequestPkcs7 = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs7
            $SignerCertificate = $null
            $HashAlgorithmObject = $null

            try {

                # First we must load the given Certificate Request
                try {
                    $CertRequestPkcs10.InitializeDecode(
                        $CertificateRequest,
                        $EncodingType.XCN_CRYPT_STRING_BASE64_ANY
                    )
                } catch {
                    Write-Error -Message $PSItem.Exception.Message
                    return
                }

                # Build the PKCS#7 Message based on the PKCS#10 Certificate Request
                $CertRequestPkcs7.InitializeFromInnerRequest($CertRequestPkcs10)

                # Create a Signer Certificate Structure
                $SignerCertificate = New-Object -ComObject X509Enrollment.CSignerCertificate
                $SignerCertificate.Initialize(
                    [int]($SigningCert.PSParentPath -match "Machine"),
                    $X509PrivateKeyVerify.VerifyNone, # We did this already during Parameter Validation
                    $EncodingType.XCN_CRYPT_STRING_BASE64,
                    [Convert]::ToBase64String($SigningCert.RawData)
                )
                $CertRequestPkcs7.SignerCertificate = $SignerCertificate

                # Append the Requester Name in Form of DOMAIN\Username here
                if ($RequesterName) {
                    $CertRequestPkcs7.RequesterName = $RequesterName
                }

                # Specifying the Hashing Algorithm to use for the CMS message
                $HashAlgorithmObject = New-Object -ComObject X509Enrollment.CObjectId
                $HashAlgorithmObject.InitializeFromAlgorithmName(
                    $ObjectIdGroupId.XCN_CRYPT_HASH_ALG_OID_GROUP_ID,
                    $ObjectIdPublicKeyFlags.XCN_CRYPT_OID_INFO_PUBKEY_ANY,
                    $AlgorithmFlags.AlgorithmFlagsNone,
                    $SignatureHashAlgorithm
                )
                $CertRequestPkcs7.HashAlgorithm = $HashAlgorithmObject

                # The request is encoded by using Distinguished Encoding Rules (DER) as defined by the Abstract Syntax
                # Notation One (ASN.1) standard.
                # The encoding process creates a byte array. You can retrieve the byte array by calling the RawData
                # property.
                $CertRequestPkcs7.Encode()

                # Return the signed Certificate Signing Request
                "-----BEGIN PKCS #7 SIGNED DATA-----`n" +
                $CertRequestPkcs7.RawData($RequestFlags.CR_OUT_BASE64) +
                "-----END PKCS #7 SIGNED DATA-----"
            } finally {
                # Those not created yet are still $null, which Unregister-ComObject skips
                $HashAlgorithmObject, $SignerCertificate, $CertRequestPkcs7, $CertRequestPkcs10 | Unregister-ComObject
            }
        }
    }

}
