function Convert-StringToHex {
    <#
    .SYNOPSIS
    Converts each Character of a String to a Hexadecimal Representation of it's ASCII value
    #>
    [cmdletbinding()]
    [OutputType([System.String])]
    param (
        # The String to convert. Only Characters with Code Points 0-255 are allowed, as only those can be
        # represented as fixed-width 2-digit hex.
        [Parameter(Mandatory = $True)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
                foreach ($Char in $_.ToCharArray()) {
                    if ([int]$Char -gt 255) {
                        throw ("String contains non-ASCII character '$Char' (code point $([int]$Char)), " +
                            "which cannot be represented as a fixed-width 2-digit hex value.")
                    }
                }
                $True
            })]
        [string]
        $String
    )

    process {

        $HexString = (

            $String.ToCharArray() | ForEach-Object -Process {

                [String]::Format("{0:X2}", [int]$_)

            }

        ) -join ''

        $HexString

    }

}
