function Test-IsElevated {
    <#
    .SYNOPSIS
    Returns True if the current Process runs with Elevation (as Administrator).
    #>
    [CmdletBinding()]
    # Its own function, so tests can mock the elevation check
    [OutputType([Bool])]
    param()

    ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole] "Administrator"
    )
}
