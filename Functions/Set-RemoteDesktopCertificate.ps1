function Set-RemoteDesktopCertificate {
    <#
    .SYNOPSIS
    Sets the Certificate for the Remote Desktop Session Host on the local System.

    .OUTPUTS
    Returns True as a boolean Value on success.

    .EXAMPLE
    Get-ChildItem -Path Cert:\LocalMachine\My\85CF977C7E32CE808E9D92C61FDB9A43437DC4A2 | Set-RemoteDesktopCertificate

    Sets the given Certificate from the machine Certificate Store as the Remote Desktop Session Host Certificate.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.Boolean])]
    param(
        # The Certificate that is desired to be used by the local System for the Remote Desktop Session Host as an
        # X509Certificate2 Object.
        # Must reside in the "My" Folder of the machine Certificate Store.
        # Must have a private Key associated.
        # Must contain either the Server Authentication or the Remote Desktop Authentication Enhanced Key Usage.
        [Parameter(
            ValuefromPipeline = $True,
            Mandatory = $True
        )]
        # A certificate not read from a store has no PSParentPath, and one without an EKU extension has an empty
        # EnhancedKeyUsageList: both are rejected without reading what isn't there.
        [ValidateScript({
                ($_.HasPrivateKey) -and
                ($_.PSObject.Properties['PSParentPath']) -and
                ($_.PSParentPath -match "LocalMachine\\My") -and
                ($_.EnhancedKeyUsageList | Where-Object -FilterScript {
                    $_.ObjectId -in $Oid.XCN_OID_PKIX_KP_SERVER_AUTH, $Oid.XCN_OID_KP_RDC
                })
            })]
        [Security.Cryptography.X509Certificates.X509Certificate2]
        $Certificate
    )

    begin {}

    process {

        if (-not (Test-IsElevated)) {
            Write-Error -Message "This must be run with Elevation (Run as Administrator)!"
            return
        }

        try {

            # Stop, so a failure ends up in the Catch block instead of being reported as success
            $TerminalServicesConfig = Get-CimInstance `
                -ClassName "Win32_TSGeneralSetting" `
                -Namespace root\cimv2\terminalservices `
                -Filter "TerminalName='RDP-tcp'" `
                -ErrorAction Stop

            $Target = "Remote Desktop listener RDP-tcp"
            $Action = "Use certificate $($Certificate.Thumbprint)"
            if ($PSCmdlet.ShouldProcess($Target, $Action)) {

                [void](Set-CimInstance -CimInstance $TerminalServicesConfig -Property @{
                        SSLCertificateSHA1Hash = "$($Certificate.Thumbprint)"
                    } -ErrorAction Stop -Confirm:$false)

                return $True
            }

        } catch {
            Write-Error -Message $PSItem.Exception.Message
            return
        }

    }

    end {}
}
