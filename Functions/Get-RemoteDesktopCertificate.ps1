function Get-RemoteDesktopCertificate {
    <#
    .SYNOPSIS
    Gets the currently configured Certificate for the Remote Desktop Session Host on the local System.

    .OUTPUTS
    The Certificate that is currently used by the local System for the Remote Desktop Session Host as an
    X509Certificate2 Object.

    .EXAMPLE
    Get-RemoteDesktopCertificate

    Returns the Certificate the Remote Desktop Session Host currently uses.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param()

    process {

        $Setting = Get-CimInstance `
            -ClassName "Win32_TSGeneralSetting" `
            -Namespace root\cimv2\terminalservices -Filter "TerminalName='RDP-tcp'"

        # If no Certificate is set, we get "0000000000000000000000000000000000000000" returned.
        # Nothing at all comes back when the setting could not be read - without a thumbprint, the
        # store lookup below would list every certificate in the store.
        $Thumbprint = $null
        if ($null -ne $Setting) {
            $Thumbprint = $Setting.SSLCertificateSHA1Hash
        }
        if ($Thumbprint -and ($Thumbprint -ne '0000000000000000000000000000000000000000')) {

            # It can either be in the My or the Remote Desktop Certificate Store
            "My", "Remote Desktop" | ForEach-Object -Process {

                return (Get-ChildItem `
                        -Path Cert:\LocalMachine\$($_)\$Thumbprint `
                        -ErrorAction SilentlyContinue)

            }

        }
    }
}
