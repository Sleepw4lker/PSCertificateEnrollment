function Get-EnrollmentPolicy {
    <#
    .SYNOPSIS
    Gets the Certificate Enrollment Policy Servers registered for the current User or for the local Machine.

    .OUTPUTS
    Microsoft.Win32.RegistryKey. One Registry Key per registered Enrollment Policy Server.

    .EXAMPLE
    Get-EnrollmentPolicy

    Lists the Enrollment Policy Servers registered for the current User.

    .EXAMPLE
    Get-EnrollmentPolicy -Identifier 4a2ef1e6bb9e1a7b2c6d1d1e5c4f40c0c3a8e7f1 -MachineContext

    Gets the Enrollment Policy Server with the given Identifier registered for the local Machine.
    #>
    [CmdletBinding()]
    [OutputType([Microsoft.Win32.RegistryKey])]
    param(
        # The Identifier of an Enrollment Policy Server, as New-EnrollmentPolicy derives it from its URL (40 hex
        # characters). Returns all registered Enrollment Policy Servers if not specified.
        [Parameter(Mandatory = $false, ValueFromPipeline = $true)]
        [ValidatePattern("^[0-9a-fA-F]{40}$")]
        [String]
        $Identifier,

        # Gets the Enrollment Policy Servers registered for the local Machine instead of the current User.
        [Alias("Machine")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $MachineContext
    )

    process {

        if ($MachineContext.IsPresent) {
            $RegistryRoot = "HKLM:\Software\Microsoft\Cryptography\PolicyServers"
        } else {
            $RegistryRoot = "HKCU:\Software\Microsoft\Cryptography\PolicyServers"
        }

        if ($Identifier) {
            Get-Item -Path "$RegistryRoot\$Identifier" -ErrorAction SilentlyContinue
        } else {
            Get-ChildItem -Path $RegistryRoot -ErrorAction SilentlyContinue
        }
    }
}
