function Get-CertificateByThumbprint {
    <#
    .SYNOPSIS
    Gets a Certificate by its Thumbprint from the personal Store of the current User or, failing that, of the Machine.
    Throws if neither has it.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        # The SHA-1 Thumbprint of the Certificate.
        [Parameter(Mandatory = $True)]
        [ValidatePattern("^[0-9a-fA-F]{40}$")]
        [String]
        $Thumbprint
    )

    foreach ($StoreName in @("CurrentUser", "LocalMachine")) {

        $Certificate = Get-ChildItem -Path "Cert:\$StoreName\My\$Thumbprint" -ErrorAction SilentlyContinue
        if ($Certificate) {
            return $Certificate
        }
    }

    throw "Certificate $Thumbprint not found!"
}
