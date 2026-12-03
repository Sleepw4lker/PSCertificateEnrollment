function Grant-PrivateKeyPermission {
    <#
    .SYNOPSIS
    Grants an Identity Read Access to the Private Key of a Certificate.

    .DESCRIPTION
    Adds an Access Control Entry for Read Access (GENERIC_READ) to the Security Descriptor of the Private Key. Works
    for Keys in a Key Storage Provider (KSP); Keys in a legacy Cryptographic Service Provider (CSP) are not supported.

    .OUTPUTS
    System.Security.Cryptography.X509Certificates.X509Certificate2. The Certificate that was passed in.

    .EXAMPLE
    Get-ChildItem -Path Cert:\LocalMachine\My\85CF977C7E32CE808E9D92C61FDB9A43437DC4A2 | Grant-PrivateKeyPermission

    Grants NETWORK SERVICE Read Access to the Private Key of the Certificate.

    .EXAMPLE
    $Certificate = Get-ChildItem -Path Cert:\LocalMachine\My\85CF977C7E32CE808E9D92C61FDB9A43437DC4A2
    Grant-PrivateKeyPermission -Certificate $Certificate -Identity "NT AUTHORITY\LOCAL SERVICE"

    Grants LOCAL SERVICE Read Access to the Private Key of the Certificate.
    #>
    [cmdletbinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        # The Certificate whose Private Key the Identity gets Access to. Must have a Private Key and come from a
        # Certificate Store.
        [Parameter(Mandatory = $True, ValueFromPipeline = $True)]
        [ValidateScript({
                # Read from a certificate store: one built in memory has no PSParentPath at all
                ($_.HasPrivateKey) -and ($_.PSObject.Properties['PSParentPath']) -and ($null -ne $_.PSParentPath)
            })]
        [Security.Cryptography.X509Certificates.X509Certificate2]
        $Certificate,

        # The Identity to grant Access to, in the Form "DOMAIN\Name". Defaults to "NT AUTHORITY\NETWORK SERVICE".
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('^[ \-_a-zA-Z0-9]{1,15}\\[ \-_a-zA-Z0-9]{1,15}\$?$')]
        [String]
        $Identity = "NT AUTHORITY\NETWORK SERVICE"
    )

    begin {

        $Sid = (New-Object -TypeName Security.Principal.NTAccount($Identity)).Translate(
            [System.Security.Principal.SecurityIdentifier])

        # The legacy CSPs installed on this machine. .NET opens their keys through CNG as well, so
        # the provider name is what tells them apart from keys in a key storage provider.
        $CspNames = @(Get-ChildItem -Path "HKLM:\SOFTWARE\Microsoft\Cryptography\Defaults\Provider" |
                ForEach-Object PSChildName)
    }

    process {

        if ($Certificate.PublicKey.Oid.Value.Equals("1.2.840.113549.1.1.1")) {
            $PrivateKeyObject =
            [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        } else {
            $PrivateKeyObject =
            [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
        }

        # Both return nothing for any other kind of key, an ECDH key for instance
        if ($null -eq $PrivateKeyObject) {
            Write-Error -Message ("The private key of $($Certificate.Thumbprint) is neither an RSA nor an ECDSA key. " +
                "Changing its permissions is not supported.")
            return
        }

        # Keys in a legacy CSP are out of reach: CNG cannot read their security descriptor, and the
        # CAPI route through CspKeyContainerInfo.CryptoKeySecurity asks for the SACL as well, which
        # needs SeSecurityPrivilege (and does not exist in .NET at all)
        if ($PrivateKeyObject.Key.Provider.Provider -in $CspNames) {
            Write-Error -Message ("The private key of $($Certificate.Thumbprint) resides in the legacy CSP " +
                "`"$($PrivateKeyObject.Key.Provider.Provider)`". Changing its permissions is not supported - " +
                "use a key storage provider such as the Microsoft Software Key Storage Provider.")
            return
        }

        $NCRYPT_SECURITY_DESCR_PROPERTY = "Security Descr"
        $DACL_SECURITY_INFORMATION = 4

        $GENERIC_READ = 0x80000000

        $CngProperty = $PrivateKeyObject.Key.GetProperty($NCRYPT_SECURITY_DESCR_PROPERTY, $DACL_SECURITY_INFORMATION)

        # CommonSecurityDescriptor rather than CryptoKeySecurity: the latter does not exist in .NET
        $Security = New-Object -TypeName Security.AccessControl.CommonSecurityDescriptor(
            $false, $false, [byte[]]$CngProperty.GetValue(), 0)

        # Merges with an existing entry for the same identity, like AddAccessRule did
        $Security.DiscretionaryAcl.AddAccess(
            [System.Security.AccessControl.AccessControlType]::Allow,
            $Sid,
            $GENERIC_READ,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None)

        $SecurityDescriptor = New-Object -TypeName Byte[] -ArgumentList $Security.BinaryLength
        $Security.GetBinaryForm($SecurityDescriptor, 0)

        $NewCngProperty = New-Object -TypeName Security.Cryptography.CngProperty(
            $CngProperty.Name,
            $SecurityDescriptor,
            ([System.Security.Cryptography.CngPropertyOptions]::Persist -bor $DACL_SECURITY_INFORMATION))

        $PrivateKeyObject.Key.SetProperty($NewCngProperty)

        $Certificate
    }
}
