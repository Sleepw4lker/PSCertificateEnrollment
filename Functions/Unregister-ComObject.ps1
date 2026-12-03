function Unregister-ComObject {
    <#
    .SYNOPSIS
    Releases a COM Object and runs the Garbage Collector, so the Object is freed at once.
    #>
    [CmdletBinding()]
    [OutputType([System.Void])]
    param (
        # The COM Object to release. $null is skipped.
        [Parameter(Mandatory = $false, ValueFromPipeline = $true)]
        [System.__ComObject]
        $ComObject
    )

    process {

        try {
            if ($null -ne $ComObject) {
                [System.Runtime.InteropServices.Marshal]::ReleaseComObject($ComObject) | Out-Null
            }
        } catch {
            Write-Error "Failed to release COM object: $_"
        } finally {
            $ComObject = $null
            [System.GC]::Collect()
            [System.GC]::WaitForPendingFinalizers()
            [System.GC]::Collect()
        }
    }
}
