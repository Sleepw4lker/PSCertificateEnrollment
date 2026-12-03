function Remove-EnrollmentPolicy {
    <#
    .SYNOPSIS
    Removes a registered Certificate Enrollment Policy Server for the current User or for the local Machine.

    .OUTPUTS
    None.

    .EXAMPLE
    Remove-EnrollmentPolicy -Identifier 4a2ef1e6bb9e1a7b2c6d1d1e5c4f40c0c3a8e7f1

    Removes the Enrollment Policy Server with the given Identifier registered for the current User.

    .EXAMPLE
    Get-EnrollmentPolicy -MachineContext | ForEach-Object PSChildName | Remove-EnrollmentPolicy -MachineContext

    Removes all Enrollment Policy Servers registered for the local Machine. Must be run with Elevation.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    # Medium, not High: an exception in docs/conventions/powershell.md, "Where this repository departs from these
    # conventions".
    [OutputType([System.Void])]
    param(
        # The Identifier of the Enrollment Policy Server to remove, as Get-EnrollmentPolicy shows it (40 hex
        # characters).
        [Parameter(Mandatory = $True, ValueFromPipeline = $true)]
        [ValidatePattern("^[0-9a-fA-F]{40}$")]
        [String]
        $Identifier,

        # Removes the Enrollment Policy Server registered for the local Machine instead of the current User.
        # You must execute the Command with Elevation (Run as Administrator) then.
        [Alias("Machine")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $MachineContext
    )

    begin {}

    process {

        if ($MachineContext.IsPresent) {

            if (-not (Test-IsElevated)) {
                Write-Error -Message ("This must be run with Elevation (Run as Administrator) " +
                    "when using the Machine Context!")
                return
            }

            $RegistryRoot = "HKLM:\Software\Microsoft\Cryptography\PolicyServers"
        } else {
            $RegistryRoot = "HKCU:\Software\Microsoft\Cryptography\PolicyServers"
        }

        if ($PSCmdlet.ShouldProcess("$RegistryRoot\$Identifier", 'Remove enrollment policy server')) {
            Remove-Item -Path "$RegistryRoot\$Identifier" -Force -Confirm:$false
        }

    }

    end {}
}
