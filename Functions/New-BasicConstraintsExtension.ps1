function New-BasicConstraintsExtension {
    <#
    .SYNOPSIS
    Returns the BASE64-encoded Basic Constraints Extension, marked critical.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory only, changes no state.')]
    [CmdletBinding()]
    [OutputType([System.String])]
    param(
        # Marks the Subject as a Certification Authority.
        [Switch]
        $IsCA = $false,

        # The Path Length Constraint. -1 means none.
        [Parameter(Mandatory = $false)]
        [Int]
        $PathLength = -1
    )

    $BasicConstraintsExtension = New-Object -ComObject X509Enrollment.CX509ExtensionBasicConstraints

    try {

        $BasicConstraintsExtension.InitializeEncode($IsCA, $PathLength)
        $BasicConstraintsExtension.Critical = $True

        return $BasicConstraintsExtension.RawData($EncodingType.XCN_CRYPT_STRING_BASE64)
    } finally {
        $BasicConstraintsExtension | Unregister-ComObject
    }
}
