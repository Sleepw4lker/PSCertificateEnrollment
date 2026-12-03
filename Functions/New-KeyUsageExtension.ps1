function New-KeyUsageExtension {
    <#
    .SYNOPSIS
    Returns the BASE64-encoded Key Usage Extension.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory only, changes no state.')]
    [CmdletBinding()]
    [OutputType([System.String])]
    param(
        # One or more Key Usages.
        [Parameter(Mandatory = $True)]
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
        $KeyUsage
    )

    [Security.Cryptography.X509Certificates.X509KeyUsageFlags]$KeyUsageFlags = $KeyUsage

    $KeyUsageExtension = New-Object -ComObject X509Enrollment.CX509ExtensionKeyUsage

    try {
        $KeyUsageExtension.InitializeEncode([Int]$KeyUsageFlags)

        return $KeyUsageExtension.RawData($EncodingType.XCN_CRYPT_STRING_BASE64)
    } finally {
        $KeyUsageExtension | Unregister-ComObject
    }
}
