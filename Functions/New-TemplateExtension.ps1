function New-TemplateExtension {
    <#
    .SYNOPSIS
    Returns the BASE64-encoded Certificate Template Information (V2 Template) Extension.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory only, changes no state.')]
    [CmdletBinding()]
    [OutputType([System.String])]
    param(
        # The Object Identifier of the Certificate Template.
        [Parameter(Mandatory = $true)]
        [String]
        $ObjectIdentifier,

        # The Major Version of the Certificate Template. Defaults to 100.
        [Parameter(Mandatory = $false)]
        [Int]
        $MajorVersion = 100,

        # The Minor Version of the Certificate Template. Defaults to 1.
        [Parameter(Mandatory = $false)]
        [Int]
        $MinorVersion = 1
    )

    $TemplateExtension = New-Object -ComObject X509Enrollment.CX509ExtensionTemplate
    $TemplateOid = New-Object -ComObject X509Enrollment.CObjectId

    try {
        $TemplateOid.InitializeFromValue($ObjectIdentifier)
        $TemplateExtension.InitializeEncode($TemplateOid, $MajorVersion, $MinorVersion)

        return $TemplateExtension.RawData($EncodingType.XCN_CRYPT_STRING_BASE64)
    } finally {
        $TemplateExtension | Unregister-ComObject
        $TemplateOid | Unregister-ComObject
    }
}
