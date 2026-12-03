function ConvertFrom-PemToBase64 {
    <#
    .SYNOPSIS
    Removes the PEM Armor Lines and all Whitespace from a PEM String, leaving the BASE64 Content.
    #>
    [CmdletBinding()]
    [OutputType([System.String])]
    param (
        # The PEM String, for example a Certificate Request.
        [Parameter(Mandatory = $True)]
        [ValidateNotNullOrEmpty()]
        [string]$String
    )

    # Each armor line on its own, so the Base64 between them survives even when everything is on one line
    return $String -replace "-----(BEGIN|END) [^-]+-----", "" -replace "\s", ""
}
