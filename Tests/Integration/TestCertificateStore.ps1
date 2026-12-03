# Store bookkeeping for the integration tests, dot-sourced by them and by Remove-TestArtifacts.ps1.
#
# Everything a test adds to the CurrentUser certificate stores has to go again, private keys
# included - the CI runner is a long-lived machine. The stores are read with IncludeArchived,
# because listing the Cert: drive does not show archived certificates.
#
# Root is only ever checked, never cleaned: removing from CurrentUser\Root shows a confirmation
# dialog, which would block a non-interactive run. Tests must not put anything there.

$Script:TestCertificateStores = @('My', 'REQUEST', 'CA')

function Get-TestStoreCertificate {
    <#
    .SYNOPSIS
    Returns copies of all certificates in a CurrentUser store, archived ones included.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseOutputTypeCorrectly', '',
        Justification = 'The rule sees the array subexpression; the pipeline unrolls it into certificates.')]
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param([Parameter(Mandatory)][string] $StoreName)

    $Store = [System.Security.Cryptography.X509Certificates.X509Store]::new($StoreName, 'CurrentUser')
    $Store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, IncludeArchived')
    try {
        # Copy, so the certificates outlive the store handle
        @($Store.Certificates |
                ForEach-Object { [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($_) })
    } finally {
        $Store.Close()
    }
}

# Thumbprints of everything in the stores a test may touch, plus Root
function Get-StoreSnapshot {
    <#
    .SYNOPSIS
    Returns the thumbprints in each test store, by store name.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Hashtable])]
    param()

    $Snapshot = @{}
    foreach ($StoreName in $Script:TestCertificateStores + 'Root') {
        $Snapshot[$StoreName] = @(Get-TestStoreCertificate -StoreName $StoreName | ForEach-Object Thumbprint)
    }
    $Snapshot
}

# Removes certificates and their private keys from the test stores and returns what was removed.
# The filter gets each certificate and the name of its store: & $Filter $Certificate $StoreName
function Remove-TestStoreCertificate {
    <#
    .SYNOPSIS
    Removes the certificates the filter matches from the test stores, with their private keys.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.Management.Automation.PSCustomObject])]
    param([Parameter(Mandatory)][scriptblock] $Filter)

    foreach ($StoreName in $Script:TestCertificateStores) {
        foreach ($Certificate in @(Get-TestStoreCertificate -StoreName $StoreName |
                    Where-Object { & $Filter $_ $StoreName })) {

            # A path to the certificate reaches archived ones too, and -DeleteKey handles CNG as
            # well as legacy CSP keys
            $Path = "Cert:\CurrentUser\$StoreName\$($Certificate.Thumbprint)"
            if (-not $PSCmdlet.ShouldProcess($Path, 'Remove the certificate and its private key')) {
                continue
            }
            Remove-Item -LiteralPath $Path -DeleteKey:$Certificate.HasPrivateKey -Force -ErrorAction Stop

            [PSCustomObject]@{
                Store      = $StoreName
                Thumbprint = $Certificate.Thumbprint
                Subject    = $Certificate.Subject
            }
        }
    }
}

# Removes everything added since the snapshot was taken. Returns what landed in Root, which the
# caller should treat as a failure.
function Remove-StoreDelta {
    <#
    .SYNOPSIS
    Removes what was added to the test stores since the snapshot, and returns the Root certificates added since.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseOutputTypeCorrectly', '',
        Justification = 'The rule sees the array subexpression; the pipeline unrolls it into certificates.')]
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param([Parameter(Mandatory)][hashtable] $Snapshot)

    $null = Remove-TestStoreCertificate -Filter {
        param($Certificate, $StoreName)
        $Certificate.Thumbprint -notin $Snapshot[$StoreName]
    }

    @(Get-TestStoreCertificate -StoreName 'Root' | Where-Object { $_.Thumbprint -notin $Snapshot['Root'] })
}
