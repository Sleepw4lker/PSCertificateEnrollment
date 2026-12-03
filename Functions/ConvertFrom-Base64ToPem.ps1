function ConvertFrom-Base64ToPem {
    <#
    .SYNOPSIS
    Wraps a BASE64-encoded Certificate into PEM Armor, with Lines of 64 Characters.
    #>
    [CmdletBinding()]
    [OutputType([System.String])]
    param (
        # The BASE64-encoded Certificate.
        [Parameter(Mandatory = $True)]
        [ValidateNotNullOrEmpty()]
        [string]$String
    )

    return "-----BEGIN CERTIFICATE-----`n" +
    "$(($String -split "(.{64})" | Where-Object {$_ -match '\S'}) -join "`n")" +
    "`n-----END CERTIFICATE-----"
}
