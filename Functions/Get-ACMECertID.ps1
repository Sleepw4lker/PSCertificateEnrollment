function Get-ACMECertID {
    <#
    .SYNOPSIS
        Calculates the ACME Renewal Information (ARI) certID of a certificate.

    .DESCRIPTION
        ACME Renewal Information (RFC 9773) identifies a certificate by its certID: the base64url
        encoded keyIdentifier of the certificate's Authority Key Identifier, a period, and the
        base64url encoded DER serial number, both without padding. Callers append the certID to the
        renewalInfo URL of the ACME directory with "/" to ask the CA when to renew the certificate.

        This function works offline and only inspects the certificate it is given. It does not
        contact an ACME server. A certificate without an Authority Key Identifier extension, or one
        whose Authority Key Identifier carries no keyIdentifier, has no certID. For such a
        certificate a non-terminating error is written and no object is returned.

    .OUTPUTS
        PSCustomObject with the properties Thumbprint, KeyIdentifier (Authority Key Identifier
        keyIdentifier as hex), SerialNumber (as hex) and CertID.

    .EXAMPLE
        Get-ChildItem Cert:\LocalMachine\My | Get-ACMECertID

        Calculates the certID of every certificate in the local computer's personal store.

    .EXAMPLE
        $RenewalInfoUrl = "https://acme.example.com/renewal-info"
        $CertID = (Get-ACMECertID -Certificate $Cert).CertID
        $Uri = "$RenewalInfoUrl/$CertID"

        Builds the URL to query the renewal information of a certificate from the renewalInfo URL of an ACME directory.
    #>

    [CmdletBinding()]
    [OutputType([System.Management.Automation.PSCustomObject])]
    param(
        # The certificate to calculate the certID for. Accepts pipeline input.
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]
        $Certificate
    )

    process {

        # A loop rather than Select-Object -First 1, which leaks a StopUpstreamCommandsException into $Error on 5.1
        $AkiExtension = $null
        foreach ($Extension in $Certificate.Extensions) {
            if ($Extension.Oid.Value -eq $Oid.szOID_AUTHORITY_KEY_IDENTIFIER2) {
                $AkiExtension = $Extension
                break
            }
        }

        if ($null -eq $AkiExtension) {
            Write-Error -Message ("The certificate $($Certificate.Thumbprint) " +
                "has no Authority Key Identifier extension, so it has no certID.")
            return
        }

        # AuthorityKeyIdentifier ::= SEQUENCE {
        #   keyIdentifier             [0] IMPLICIT OCTET STRING OPTIONAL,
        #   authorityCertIssuer       [1] GeneralNames OPTIONAL,
        #   authorityCertSerialNumber [2] CertificateSerialNumber OPTIONAL }
        # System.Formats.Asn1 and X509AuthorityKeyIdentifierExtension are not available on .NET
        # Framework, so the few TLVs needed are read by hand
        $Der = [byte[]]$AkiExtension.RawData
        $KeyIdentifier = $null
        $Valid = $false

        # Reads the length octets at $Index, returns $null if they are malformed or run past $End
        $ReadLength = {
            param([byte[]]$Bytes, [int]$Index, [int]$End)

            if ($Index -ge $End) { return $null }
            $First = $Bytes[$Index]
            if ($First -lt 0x80) {
                return @{ Length = [int]$First; Next = $Index + 1 }
            }
            $Count = $First -band 0x7F
            if ($Count -lt 1 -or $Count -gt 4 -or ($Index + 1 + $Count) -gt $End) { return $null }
            $Length = 0L
            for ($i = 1; $i -le $Count; $i++) {
                $Length = ($Length * 256) + $Bytes[$Index + $i]
            }
            if ($Length -gt [int]::MaxValue) { return $null }
            return @{ Length = [int]$Length; Next = $Index + 1 + $Count }
        }

        if ($Der.Length -ge 2 -and $Der[0] -eq 0x30) {
            $Outer = & $ReadLength $Der 1 $Der.Length
            if ($null -ne $Outer -and ($Outer.Next + $Outer.Length) -le $Der.Length) {
                $Valid = $true
                $Position = $Outer.Next
                $End = $Outer.Next + $Outer.Length

                while ($Position -lt $End) {
                    $Tag = $Der[$Position]
                    $Header = & $ReadLength $Der ($Position + 1) $End
                    if ($null -eq $Header -or ($Header.Next + $Header.Length) -gt $End) {
                        $Valid = $false
                        break
                    }
                    if ($Tag -eq 0x80) {
                        $KeyIdentifier = New-Object -TypeName Byte[] -ArgumentList $Header.Length
                        [System.Array]::Copy($Der, $Header.Next, $KeyIdentifier, 0, $Header.Length)
                        break
                    }
                    $Position = $Header.Next + $Header.Length
                }
            }
        }

        if (-not $Valid -and $null -eq $KeyIdentifier) {
            Write-Error -Message ("The Authority Key Identifier extension of the certificate " +
                "$($Certificate.Thumbprint) is malformed, so it has no certID.")
            return
        }

        if ($null -eq $KeyIdentifier -or $KeyIdentifier.Length -eq 0) {
            Write-Error -Message ("The Authority Key Identifier extension of the certificate " +
                "$($Certificate.Thumbprint) has no keyIdentifier, so it has no certID.")
            return
        }

        # SerialNumber is the big-endian hex of the DER INTEGER content octets, a leading 00 included.
        # GetSerialNumber() would return them little-endian
        $SerialHex = $Certificate.SerialNumber
        if ($SerialHex.Length % 2 -eq 1) { $SerialHex = "0$SerialHex" }
        $SerialBytes = New-Object -TypeName Byte[] -ArgumentList ($SerialHex.Length / 2)
        for ($i = 0; $i -lt $SerialBytes.Length; $i++) {
            $SerialBytes[$i] = [Convert]::ToByte($SerialHex.Substring($i * 2, 2), 16)
        }

        $ToBase64Url = {
            param([byte[]]$Bytes)
            [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        }

        [PSCustomObject]@{
            Thumbprint    = $Certificate.Thumbprint
            KeyIdentifier = [BitConverter]::ToString($KeyIdentifier).Replace('-', '')
            SerialNumber  = $SerialHex.ToUpperInvariant()
            CertID        = "$(& $ToBase64Url $KeyIdentifier).$(& $ToBase64Url $SerialBytes)"
        }
    }
}
