function Convert-DERToBASE64 {
    <#
    .SYNOPSIS
    Converts a DER String to a BASE64-encoded Byte Array
    #>
    [cmdletbinding()]
    [OutputType([System.String])]
    param (
        # The DER Object as a Hex String.
        [Parameter(Mandatory = $True)]
        [ValidatePattern("^([0-9a-fA-F]{2})+$")]
        [string]
        $String
    )

    process {

        # Convert to Byte Array
        $ByteArray = $(

            for ($i = 0; $i -lt $String.length; $i += 2) {

                [byte]"0x$($String.SubString($i,2))"

            }

        )

        # Convert Byte Array to BASE64
        [Convert]::ToBase64String($ByteArray)

    }

}
