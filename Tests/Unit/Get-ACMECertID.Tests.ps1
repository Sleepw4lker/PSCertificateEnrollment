BeforeAll {
    Import-Module "$PSScriptRoot\..\..\PSCertificateEnrollment.psd1" -Force

    $script:Disposables = [System.Collections.Generic.List[System.IDisposable]]::new()

    # In-memory certificates only - nothing is written to a certificate store, key container or file
    $IssuerKey = [System.Security.Cryptography.RSA]::Create(2048)
    $script:Disposables.Add($IssuerKey)
    $IssuerRequest = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=Test Issuer', $IssuerKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $IssuerRequest.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $script:Issuer = $IssuerRequest.CreateSelfSigned(
        [DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1))
    $script:Disposables.Add($script:Issuer)

    # Issues a certificate with the given serial number (big-endian content octets) and, unless
    # $AkiDer is $null, a raw Authority Key Identifier extension with exactly those DER bytes
    function New-TestCertificate {
        <#
        .SYNOPSIS
        Creates an in-memory certificate issued by the test issuer, with the given serial and AKI.
        #>
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds an in-memory certificate only; nothing outside the process changes.')]
        [CmdletBinding()]
        [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
        param([byte[]] $Serial, [byte[]] $AkiDer)
        $Key = [System.Security.Cryptography.RSA]::Create(2048)
        $script:Disposables.Add($Key)
        $Request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=Test Subject', $Key, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if ($null -ne $AkiDer) {
            $Request.CertificateExtensions.Add(
                [System.Security.Cryptography.X509Certificates.X509Extension]::new('2.5.29.35', $AkiDer, $false))
        }
        $Cert = $Request.Create(
            $script:Issuer, [DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddMinutes(30), $Serial)
        $script:Disposables.Add($Cert)
        $Cert
    }

    function ConvertTo-ByteArray {
        <#
        .SYNOPSIS
        Converts a hex string to a byte array.
        #>
        [CmdletBinding()]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseOutputTypeCorrectly', '',
            Justification = 'The rule sees the unary comma as an array; it wraps the Byte[], which is emitted whole.')]
        [OutputType([System.Byte[]])]
        param([string] $Hex)
        , [byte[]]@(for ($i = 0; $i -lt $Hex.Length; $i += 2) { [Convert]::ToByte($Hex.Substring($i, 2), 16) })
    }

    function ConvertTo-Base64Url {
        <#
        .SYNOPSIS
        Encodes bytes as base64url without padding.
        #>
        [CmdletBinding()]
        [OutputType([System.String])]
        param([byte[]] $Bytes)
        [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    }

    # RFC 9773 example: keyIdentifier and serial number 00:87:65:43:21
    $script:RfcKeyId = '69885B6B87464041E1B37B847BA0AE2CDE01C8D4'
    $script:RfcSerial = ConvertTo-ByteArray '0087654321'
    # 30 16 { 80 14 <keyIdentifier> }
    $script:RfcAki = ConvertTo-ByteArray "30168014$($script:RfcKeyId)"
}

AfterAll {
    foreach ($Disposable in $script:Disposables) { $Disposable.Dispose() }
    Remove-Module -Name PSCertificateEnrollment -Force -ErrorAction SilentlyContinue
}

Describe 'Get-ACMECertID' {

    It 'returns the certID of the RFC 9773 example, keeping the leading 00 of the serial number' {
        $Cert = New-TestCertificate -Serial $script:RfcSerial -AkiDer $script:RfcAki
        $Cert.SerialNumber | Should -Be '0087654321'

        $Result = Get-ACMECertID -Certificate $Cert

        $Result.CertID | Should -Be 'aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE'
    }

    It 'returns Thumbprint, KeyIdentifier, SerialNumber and CertID in that order' {
        $Cert = New-TestCertificate -Serial $script:RfcSerial -AkiDer $script:RfcAki

        $Result = Get-ACMECertID -Certificate $Cert

        $Result | Should -BeOfType [PSCustomObject]
        @($Result.PSObject.Properties.Name) | Should -Be @('Thumbprint', 'KeyIdentifier', 'SerialNumber', 'CertID')
        $Result.Thumbprint | Should -Be $Cert.Thumbprint
        $Result.KeyIdentifier | Should -BeExactly $script:RfcKeyId
        $Result.SerialNumber | Should -Be '0087654321'
    }

    It 'accepts the certificate from the pipeline' {
        $Cert = New-TestCertificate -Serial $script:RfcSerial -AkiDer $script:RfcAki

        ($Cert | Get-ACMECertID).CertID | Should -Be 'aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE'
    }

    It 'encodes a serial number without leading 00 as is' {
        $Cert = New-TestCertificate -Serial (ConvertTo-ByteArray '1234567890') -AkiDer $script:RfcAki

        $Result = Get-ACMECertID -Certificate $Cert

        $Result.SerialNumber | Should -Be '1234567890'
        $Expected = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.$(ConvertTo-Base64Url (ConvertTo-ByteArray '1234567890'))"
        $Result.CertID | Should -Be $Expected
    }

    It 'reads a keyIdentifier with a long-form DER length' {
        # 200 bytes: 30 81 CB { 80 81 C8 ... }
        $KeyId = [byte[]](1..200 | ForEach-Object { $_ })
        $Der = [byte[]](@(0x30, 0x81, 0xCB, 0x80, 0x81, 0xC8) + $KeyId)
        $Cert = New-TestCertificate -Serial $script:RfcSerial -AkiDer $Der

        $Result = Get-ACMECertID -Certificate $Cert

        $Result.KeyIdentifier | Should -Be ([BitConverter]::ToString($KeyId).Replace('-', ''))
        $Result.CertID | Should -Be "$(ConvertTo-Base64Url $KeyId).AIdlQyE"
    }

    It 'reads a keyIdentifier that follows other AKI fields' {
        # 30 09 { A1 03 82 01 61 | 80 02 AB CD } - keyIdentifier last
        $Der = ConvertTo-ByteArray '3009A1038201618002ABCD'
        $Cert = New-TestCertificate -Serial $script:RfcSerial -AkiDer $Der

        (Get-ACMECertID -Certificate $Cert).KeyIdentifier | Should -Be 'ABCD'
    }

    It 'writes a non-terminating error naming the thumbprint for a certificate without AKI' {
        $Cert = New-TestCertificate -Serial $script:RfcSerial -AkiDer $null

        $Result = Get-ACMECertID -Certificate $Cert -ErrorVariable Err -ErrorAction SilentlyContinue

        $Result | Should -BeNullOrEmpty
        $Err | Should -HaveCount 1
        $Err[0].Exception.Message | Should -Match $Cert.Thumbprint
        $Err[0].Exception.Message | Should -Match 'no Authority Key Identifier'
    }

    It 'writes a non-terminating error for an AKI that has no keyIdentifier' {
        # 30 09 { A1 03 82 01 61 | 82 02 01 02 } - authorityCertIssuer and serial number only
        $Cert = New-TestCertificate -Serial $script:RfcSerial -AkiDer (ConvertTo-ByteArray '3009A10382016182020102')

        $Result = Get-ACMECertID -Certificate $Cert -ErrorVariable Err -ErrorAction SilentlyContinue

        $Result | Should -BeNullOrEmpty
        $Err | Should -HaveCount 1
        $Err[0].Exception.Message | Should -Match $Cert.Thumbprint
        $Err[0].Exception.Message | Should -Match 'no keyIdentifier'
    }

    It 'writes a non-terminating error for a malformed AKI' {
        # keyIdentifier claims 20 bytes but only 2 follow
        $Cert = New-TestCertificate -Serial $script:RfcSerial -AkiDer (ConvertTo-ByteArray '30048014AABB')

        $Result = Get-ACMECertID -Certificate $Cert -ErrorVariable Err -ErrorAction SilentlyContinue

        $Result | Should -BeNullOrEmpty
        $Err | Should -HaveCount 1
        $Err[0].Exception.Message | Should -Match $Cert.Thumbprint
    }

    It 'continues with the next certificate of a pipeline after one without certID' {
        $Good1 = New-TestCertificate -Serial $script:RfcSerial -AkiDer $script:RfcAki
        $Bad = New-TestCertificate -Serial $script:RfcSerial -AkiDer $null
        $Good2 = New-TestCertificate -Serial (ConvertTo-ByteArray '1234567890') -AkiDer $script:RfcAki

        $Result = @($Good1, $Bad, $Good2 | Get-ACMECertID -ErrorVariable Err -ErrorAction SilentlyContinue)

        $Result | Should -HaveCount 2
        $Result[0].Thumbprint | Should -Be $Good1.Thumbprint
        $Result[1].Thumbprint | Should -Be $Good2.Thumbprint
        $Err | Should -HaveCount 1
        $Err[0].Exception.Message | Should -Match $Bad.Thumbprint
    }

    It 'terminates with -ErrorAction Stop' {
        $Cert = New-TestCertificate -Serial $script:RfcSerial -AkiDer $null

        { Get-ACMECertID -Certificate $Cert -ErrorAction Stop } | Should -Throw
    }
}
