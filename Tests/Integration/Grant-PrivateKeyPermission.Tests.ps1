# Changes the permissions of real private keys in CurrentUser\My. The certificates and their keys,
# permissions included, are removed again in AfterAll.

BeforeAll {
    Import-Module "$PSScriptRoot\..\..\PSCertificateEnrollment.psd1" -Force

    . "$PSScriptRoot\TestCertificateStore.ps1"
    $Script:StoreSnapshot = Get-StoreSnapshot

    $Script:LegacyCsp = @{ Provider = 'Microsoft Enhanced RSA and AES Cryptographic Provider'; KeySpec = 'KeyExchange' }

    function New-TestCertificate {
        <#
        .SYNOPSIS
        Creates a self-signed test certificate with a private key in Cert:\CurrentUser\My.
        #>
        [CmdletBinding(SupportsShouldProcess)]
        [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
        param([hashtable] $KeyParameters)
        if (-not $PSCmdlet.ShouldProcess('Cert:\CurrentUser\My', 'Create a test certificate')) {
            return
        }
        $Certificate = New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My `
            -NotAfter (Get-Date).AddHours(1) `
            -Subject "CN=PesterIntegrationTest-$([Guid]::NewGuid())" @KeyParameters
        Get-Item -Path "Cert:\CurrentUser\My\$($Certificate.Thumbprint)"
    }

    # The SIDs allowed on the certificate's private key, read without the function under test
    function Get-KeyAllowedSid {
        <#
        .SYNOPSIS
        Returns the SIDs that the DACL of the certificate's private key allows.
        #>
        [CmdletBinding()]
        [OutputType([System.String])]
        param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)

        $Key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if (-not $Key) {
            $Key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey(
                $Certificate)
        }

        try {
            $Descriptor = $Key.Key.GetProperty(
                'Security Descr', [System.Security.Cryptography.CngPropertyOptions]4) # DACL_SECURITY_INFORMATION
            $Security = [System.Security.AccessControl.RawSecurityDescriptor]::new([byte[]]$Descriptor.GetValue(), 0)
            $Security.DiscretionaryAcl |
                Where-Object AceType -EQ 'AccessAllowed' | ForEach-Object { $_.SecurityIdentifier.Value }
        } finally {
            $Key.Dispose()
        }
    }
}

AfterAll {
    Remove-StoreDelta -Snapshot $Script:StoreSnapshot |
        Should -BeNullOrEmpty -Because 'tests must not add anything to CurrentUser\Root'
    Remove-Module -Name PSCertificateEnrollment -Force -ErrorAction SilentlyContinue
}

Describe 'Grant-PrivateKeyPermission' -Tag 'RequiresWindows' {

    It 'grants NETWORK SERVICE access to <Case>' -ForEach @(
        @{
            Case          = 'an RSA key in a key storage provider'
            KeyParameters = @{ Provider = 'Microsoft Software Key Storage Provider' }
        }
        @{ Case = 'an ECDSA key in a key storage provider'; KeyParameters = @{ KeyAlgorithm = 'ECDSA_nistP256' } }
    ) {
        $Certificate = New-TestCertificate -KeyParameters $KeyParameters
        Get-KeyAllowedSid -Certificate $Certificate | Should -Not -Contain 'S-1-5-20'

        $Result = Grant-PrivateKeyPermission -Certificate $Certificate -ErrorAction Stop

        $Result.Thumbprint | Should -Be $Certificate.Thumbprint
        Get-KeyAllowedSid -Certificate $Certificate | Should -Contain 'S-1-5-20'
    }

    # Neither CNG nor .NET's CAPI wrappers can change their permissions without extra privileges
    It 'explains that keys in a legacy CSP are not supported' {
        $Certificate = New-TestCertificate -KeyParameters $Script:LegacyCsp

        { Grant-PrivateKeyPermission -Certificate $Certificate -ErrorAction Stop } |
            Should -Throw '*legacy CSP*not supported*'
    }

    It 'explains that a key which is neither RSA nor ECDSA is not supported' {
        $Certificate = New-TestCertificate -KeyParameters @{
            Provider     = 'Microsoft Software Key Storage Provider'
            KeyAlgorithm = 'ECDH_nistP256'
            KeyUsage     = 'KeyAgreement'
        }

        { Grant-PrivateKeyPermission -Certificate $Certificate -ErrorAction Stop } |
            Should -Throw '*neither an RSA nor an ECDSA key*not supported*'
    }

    It 'grants access to another identity' {
        $Certificate = New-TestCertificate -KeyParameters @{ Provider = 'Microsoft Software Key Storage Provider' }

        $null = Grant-PrivateKeyPermission -Certificate $Certificate -Identity 'NT AUTHORITY\LOCAL SERVICE' `
            -ErrorAction Stop

        Get-KeyAllowedSid -Certificate $Certificate | Should -Contain 'S-1-5-19'
    }

    It 'adds the permission only once when granted twice' {
        $Certificate = New-TestCertificate -KeyParameters @{ Provider = 'Microsoft Software Key Storage Provider' }

        $null = Grant-PrivateKeyPermission -Certificate $Certificate -ErrorAction Stop
        $null = Grant-PrivateKeyPermission -Certificate $Certificate -ErrorAction Stop

        @(Get-KeyAllowedSid -Certificate $Certificate | Where-Object { $_ -eq 'S-1-5-20' }).Count | Should -Be 1
    }

    It 'rejects a certificate that is not from a certificate store' {
        $Certificate = New-TestCertificate -KeyParameters @{}
        $InMemory = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate.RawData)

        { Grant-PrivateKeyPermission -Certificate $InMemory } |
            Should -Throw -ErrorId 'ParameterArgumentValidationError,Grant-PrivateKeyPermission'
    }

    # Its key lives in memory only, so nothing is written to a store
    It 'rejects a certificate with a private key that is not from a certificate store' {
        $Key = [System.Security.Cryptography.RSA]::Create(2048)
        $Request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=PesterTest in memory', $Key, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $InMemory = $Request.CreateSelfSigned(
            [DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1))

        try {
            { Grant-PrivateKeyPermission -Certificate $InMemory } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError,Grant-PrivateKeyPermission' `
                    -ExpectedMessage '*did not return a result of True*'
        } finally {
            $InMemory.Dispose()
            $Key.Dispose()
        }
    }
}
