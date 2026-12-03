function Clear-EnrollmentPolicyCache {
    <#
    .SYNOPSIS
    Clears the cached Certificate Enrollment Policies of the current User or of the local Machine.

    .DESCRIPTION
    Deletes the Contents of the X509Enrollment Cache Folder, so that the Enrollment Policies are retrieved from the
    Enrollment Policy Servers again the next time they are used.
    The former Name Clear-XCEPEnrollmentPolicyCache still works as an Alias.

    .OUTPUTS
    None.

    .EXAMPLE
    Clear-EnrollmentPolicyCache

    Clears the Enrollment Policy Cache of the current User.

    .EXAMPLE
    Clear-EnrollmentPolicyCache -MachineContext

    Clears the Enrollment Policy Cache of the local Machine. Must be run with Elevation.
    #>
    [cmdletbinding()]
    [Alias("Clear-XCEPEnrollmentPolicyCache")]
    [OutputType([System.Void])]
    param(
        # Clears the Cache of the local Machine instead of the current User.
        # You must execute the Command with Elevation (Run as Administrator) then.
        [Alias("Machine")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $MachineContext
    )

    if ($MachineContext.IsPresent) {

        if (-not (Test-IsElevated)) {
            Write-Error -Message ("This must be run with Elevation (Run as Administrator) " +
                "when using the Machine Context!")
            return
        }

        $Path = "$env:ProgramData\Microsoft\Windows\X509Enrollment"
    } else {

        $Path = "$env:USERPROFILE\AppData\Local\Microsoft\Windows\X509Enrollment"
    }

    # No cache folder yet means there is nothing to clear
    if (-not (Test-Path -Path $Path)) {
        return
    }

    Get-ChildItem -Path $Path | ForEach-Object -Process {
        Write-Verbose -Message "Deleting $($_.FullName)"
        $_ | Remove-Item -Force
    }
}
