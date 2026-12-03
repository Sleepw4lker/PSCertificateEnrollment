function Get-Hash {
    <#
    .SYNOPSIS
    Calculates the Hash Value for a given Byte Array (e.g. a DER encoded Certificate)
    The native GetCertHash seems only to work since .NET 4.8 which is not guaranteed to be present

    .OUTPUTS
    The calculated Hash Value as a Hex String.
    #>
    [cmdletbinding()]
    [OutputType([System.String])]
    param(
        # The Byte Array to calculate the Hash Value for.
        [Parameter(Mandatory = $True)]
        [Byte[]]
        $Bytes,

        # The Algorithm used to calculate the Hash Value.
        [Parameter(Mandatory = $False)]
        [String]
        [ValidateSet("MD5", "SHA1", "SHA256", "SHA384", "SHA512")]
        $HashAlgorithm = "SHA1"
    )

    $AlgorithmObject = [System.Security.Cryptography.HashAlgorithm]::Create($HashAlgorithm)

    $HashBytes = $AlgorithmObject.ComputeHash($Bytes)

    return [System.BitConverter]::ToString($HashBytes).Replace("-", [String]::Empty)
}
