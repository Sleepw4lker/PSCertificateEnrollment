function Get-KeyStorageProvider {
    <#
    .SYNOPSIS
    Enumerates all Cryptographic Service Providers (CSP) and Key Storage Providers (KSP) installed on the local machine.

    .OUTPUTS
    A list of the Cryptographic Service Providers (CSP) and Key Storage Providers (KSP) installed on the local machine.

    .EXAMPLE
    Get-KeyStorageProvider | Select-Object -Property Name

    Lists the Names of all CSPs and KSPs available on the machine.
    #>
    [cmdletbinding()]
    [OutputType([System.__ComObject])]
    param ()

    begin {
        $KspList = New-Object -ComObject X509Enrollment.CCspInformations
    }

    process {
        # Populate the List
        $KspList.AddAvailableCsps()

        # Return the List
        $KspList
    }

    end {
        [void]([System.Runtime.Interopservices.Marshal]::ReleaseComObject($KspList))
    }

}
