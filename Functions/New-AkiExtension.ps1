function New-AkiExtension {
    <#
    .SYNOPSIS
    Returns the BASE64-encoded Authority Key Identifier Extension.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory only, changes no state.')]
    [CmdletBinding()]
    [OutputType([System.String])]
    param(
        # The Key Identifier as a Hex String.
        [Parameter(Mandatory = $true)]
        [String]
        $Aki
    )

    process {

        $AkiExtension = New-Object -ComObject X509Enrollment.CX509ExtensionAuthorityKeyIdentifier

        try {

            $AkiExtension.InitializeEncode($EncodingType.XCN_CRYPT_STRING_BASE64, $(Convert-DERToBASE64 -String $Aki))

            return $AkiExtension.RawData($EncodingType.XCN_CRYPT_STRING_BASE64)
        } finally {
            # Release the COM object to prevent memory leaks
            $AkiExtension | Unregister-ComObject
        }
    }
}
