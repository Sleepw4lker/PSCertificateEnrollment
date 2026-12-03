function New-SignedCmsMessage {
    <#
    .SYNOPSIS
    Signs Data with a Certificate and returns the DER-encoded CMS (PKCS#7) SignedData Message.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory only, changes no state.')]
    [CmdletBinding()]
    [OutputType([System.Byte])]
    param(
        # The Data to sign.
        [Parameter(Mandatory = $True)]
        [Byte[]]
        $DataToSign,

        # The Certificate to sign with. Must have a Private Key.
        [Parameter(Mandatory = $True)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]
        $SignerCertificate,

        # Leaves the signed Data out of the Message (a detached Signature).
        [Switch]
        $Detached
    )

    $CmsSigner = New-Object -TypeName System.Security.Cryptography.Pkcs.CmsSigner($SignerCertificate)
    $ContentInfo = New-Object -TypeName System.Security.Cryptography.Pkcs.ContentInfo(, $DataToSign)
    $SignedCms = New-Object -TypeName System.Security.Cryptography.Pkcs.SignedCms($ContentInfo, $Detached.IsPresent)
    $SignedCms.ComputeSignature($CmsSigner)

    return $SignedCms.Encode()
}
