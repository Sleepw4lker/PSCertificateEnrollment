function Convert-StringToCertificateSerialNumber {
    <#
    .SYNOPSIS
    Converts a Serial Number given as a Hex String to the BASE64 String that CertEnroll expects.
    #>
    [CmdletBinding()]
    [OutputType([System.String])]
    param (
        # The Serial Number as a Hex String. An odd number of Digits gets a leading zero.
        [Parameter(Mandatory = $True)]
        [ValidatePattern("^[0-9a-fA-F]{1,100}$")]
        [String]
        $SerialNumber
    )

    process {

        # Why does ValidatePattern on SerialNumber allow up to 100 hex digits?

        # Building the Serialnumber of the Certificate
        # Kudos to https://www.sysadmins.lv/blog-en/self-signed-certificate-creation-with-powershell.aspx
        if ($SerialNumber.Length % 2) {
            $SerialNumber = "0" + $SerialNumber
        }

        $Bytes = $SerialNumber -split "(.{2})" |
            Where-Object { $_ } |
            ForEach-Object -Process {

                [Convert]::ToByte($_, 16)
            }

        $ByteString = [Convert]::ToBase64String($Bytes)

        return $ByteString
    }

}
