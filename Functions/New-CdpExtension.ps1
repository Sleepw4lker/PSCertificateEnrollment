function New-CdpExtension {
    <#
    .SYNOPSIS
    Returns BASE64 Encoded DER Object for the CDP Extension
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory only, changes no state.')]
    [cmdletbinding()]
    [OutputType([System.String])]
    param (
        # One or more URLs to include.
        [Parameter(Mandatory = $True)]
        [ValidateNotNullOrEmpty()]
        [string[]]
        $Url
    )

    process {

        $Output = ''

        # Building the Nodes

        foreach ($Entry in $Url) {

            # uniformResourceIdentifier
            $Output += Convert-StringToDER `
                -IdentifierOctets "86" `
                -ContentOctets $(Convert-StringtoHex -String $Entry)

        }

        # Encapsulating our Nodes

        # fullName
        $Output = Convert-StringToDER `
            -IdentifierOctets "A0" `
            -ContentOctets $Output

        # distributionPoint
        $Output = Convert-StringToDER `
            -IdentifierOctets "A0" `
            -ContentOctets $Output

        # Inner Sequence
        $Output = Convert-StringToDER `
            -IdentifierOctets "30" `
            -ContentOctets $Output

        # Outer Sequence
        $Output = Convert-StringToDER `
            -IdentifierOctets "30" `
            -ContentOctets $Output

        Convert-DERToBASE64 -String $Output

    }

}
