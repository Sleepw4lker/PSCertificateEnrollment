function Undo-CertificateArchival {
    <#
    .SYNOPSIS
    Allows for un-archiving a previously archived Certificate.

    .OUTPUTS
    None.

    .EXAMPLE
    $Thumbprint = "85CF977C7E32CE808E9D92C61FDB9A43437DC4A2"
    Undo-CertificateArchival -Thumbprint $Thumbprint -CertStoreLocation Cert:\CurrentUser\My

    Unarchives the archived Certificate with the given SHA-1 Thumbprint in the current User's personal Store.
    #>
    [cmdletbinding()]
    [OutputType([System.Void])]
    param(
        # The SHA-1 Thumbprint of the Certificate to be unarchived.
        [Parameter(Mandatory = $True)]
        [ValidatePattern("^[0-9a-fA-F]{40}$")]
        [String]
        $Thumbprint,

        # The Certificate Store Location of the Certificate to be unarchived.
        [Alias("Store")]
        [Parameter(Mandatory = $True)]
        [System.Security.Cryptography.X509Certificates.X509Store]
        $CertStoreLocation
    )

    begin {}

    process {

        # A Cert: path like "Cert:\CurrentUser\My" arrives as an X509Store named after the whole path.
        # For that one the function opens an X509Store of its own, built from the location and the
        # store name in the path, rather than the Cert: provider's object, and disposes of it again
        # (#37). A real X509Store object is the caller's and is used as it is.
        $IsCertPath = $CertStoreLocation.Name -match '^Cert:\\'

        if ($IsCertPath) {
            $CertPathPattern = '^Cert:\\(?<Location>CurrentUser|LocalMachine)\\(?<Name>[^\\]+)\\?$'
            if ($CertStoreLocation.Name -notmatch $CertPathPattern) {
                $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
                        [System.ArgumentException]::new(
                            "'$($CertStoreLocation.Name)' is not a certificate store path. Give the store as " +
                            'Cert:\CurrentUser\<StoreName> or Cert:\LocalMachine\<StoreName>, ' +
                            'for example Cert:\CurrentUser\My.'),
                        'InvalidCertStorePath',
                        [System.Management.Automation.ErrorCategory]::InvalidArgument,
                        $CertStoreLocation.Name))
            }
            $StoreLocation = [System.Security.Cryptography.X509Certificates.StoreLocation] $Matches['Location']
            $StoreName = $Matches['Name']
        } else {
            $StoreLocation = $CertStoreLocation.Location
        }

        # Ensuring we work with Elevation when messing with the Computer Certificate Store
        if ($StoreLocation -eq [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine) {

            if (-not (
                    [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
                ).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
                Write-Error -Message ("This must be run with Elevation (Run as Administrator) " +
                    "when using the Machine Context!")
                return
            }
        }

        if ($IsCertPath) {
            $CertificateStore = [System.Security.Cryptography.X509Certificates.X509Store]::new(
                $StoreName, $StoreLocation)
        } else {
            $CertificateStore = $CertStoreLocation
        }

        try {

            if ($IsCertPath) {
                # OpenExistingOnly: a path naming a store that does not exist fails, as it did through
                # the Cert: drive, instead of creating that store.
                $CertificateStore.Open('ReadWrite, IncludeArchived, OpenExistingOnly')
            } else {
                $CertificateStore.Open('ReadWrite,IncludeArchived')
            }

            try {

                $CertificateStore.Certificates | Where-Object { ($_.Thumbprint -eq $Thumbprint) } |
                    ForEach-Object -Process {

                        Write-Verbose -Message "Unarchiving Certificate with Thumbprint $Thumbprint"

                        try {
                            $_.Archived = $False
                        } catch {
                            Write-Error -Message $PSItem.Exception.Message
                            return
                        }

                    }
            } finally {
                $CertificateStore.Close()
            }
        } finally {
            if ($IsCertPath) {
                $CertificateStore.Dispose()
            }
        }

    }

    end {}
}
