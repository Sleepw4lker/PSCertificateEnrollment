# Archives real certificates in CurrentUser\My and restores them. Every certificate and key the
# tests create is removed again in AfterAll - archived or not.

BeforeAll {
    Import-Module "$PSScriptRoot\..\..\PSCertificateEnrollment.psd1" -Force

    . "$PSScriptRoot\TestCertificateStore.ps1"
    $Script:StoreSnapshot = Get-StoreSnapshot

    # A certificate in CurrentUser\My that is archived, so listing the store no longer shows it
    function New-ArchivedCertificate {
        <#
        .SYNOPSIS
        Creates an archived test certificate in Cert:\CurrentUser\My and returns its thumbprint.
        #>
        [CmdletBinding(SupportsShouldProcess)]
        [OutputType([System.String])]
        param()
        if (-not $PSCmdlet.ShouldProcess('Cert:\CurrentUser\My', 'Create an archived test certificate')) {
            return
        }
        $Certificate = New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My `
            -NotAfter (Get-Date).AddHours(1) `
            -Subject "CN=PesterIntegrationTest-$([Guid]::NewGuid())"
        Set-Archived -Thumbprint $Certificate.Thumbprint -Archived $true
        $Certificate.Thumbprint
    }

    function Set-Archived {
        <#
        .SYNOPSIS
        Sets the Archived flag of a certificate in Cert:\CurrentUser\My.
        #>
        [CmdletBinding(SupportsShouldProcess)]
        [OutputType([System.Void])]
        param([string] $Thumbprint, [bool] $Archived)
        if (-not $PSCmdlet.ShouldProcess("Cert:\CurrentUser\My\$Thumbprint", "Set Archived to $Archived")) {
            return
        }
        $Store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
        $Store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadWrite, IncludeArchived')
        try {
            ($Store.Certificates | Where-Object Thumbprint -EQ $Thumbprint).Archived = $Archived
        } finally {
            $Store.Close()
        }
    }

    function Test-Listed {
        <#
        .SYNOPSIS
        Returns whether Cert:\CurrentUser\My lists the certificate.
        #>
        [CmdletBinding()]
        [OutputType([System.Boolean])]
        param([string] $Thumbprint)
        [bool](Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object Thumbprint -EQ $Thumbprint)
    }

    # Fails unless the Cert: provider lists the certificate again. A miss is looked at twice more
    # before failing, so the failure names its cause (#37): through the provider after a short
    # pause, and through an X509Store of its own that sees archived certificates too. No retry:
    # the test fails in every case, and a certificate listed at the first look costs no extra time.
    function Assert-Listed {
        <#
        .SYNOPSIS
        Throws, naming the likely cause, when Cert:\CurrentUser\My does not list the certificate.
        #>
        [CmdletBinding()]
        [OutputType([System.Void])]
        param([string] $Thumbprint)

        if (Test-Listed -Thumbprint $Thumbprint) {
            return
        }

        Start-Sleep -Milliseconds 500
        $ListedLater = Test-Listed -Thumbprint $Thumbprint

        $Store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
        $Store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, IncludeArchived')
        try {
            $Found = @($Store.Certificates | Where-Object Thumbprint -EQ $Thumbprint)
            $Archived = if ($Found.Count -gt 0) { $Found[0].Archived } else { $null }
        } finally {
            $Store.Close()
        }

        $Seen = if ($null -eq $Archived) {
            'does not find it at all'
        } elseif ($Archived) {
            'finds it still archived'
        } else {
            'finds it not archived'
        }
        $Cause = if ($ListedLater) {
            'listed 500 ms later: timing'
        } elseif ($Archived -eq $false) {
            'not listed 500 ms later either: provider caching'
        } else {
            'not listed 500 ms later either: Undo-CertificateArchival did not restore it'
        }
        throw ("Certificate $Thumbprint was not listed in Cert:\CurrentUser\My right after the restore; " +
            "the test's own X509Store $Seen; $Cause.")
    }
}

AfterAll {
    Remove-StoreDelta -Snapshot $Script:StoreSnapshot |
        Should -BeNullOrEmpty -Because 'tests must not add anything to CurrentUser\Root'
    Remove-Module -Name PSCertificateEnrollment -Force -ErrorAction SilentlyContinue
}

Describe 'Undo-CertificateArchival' -Tag 'RequiresWindows' {

    It 'restores an archived certificate, given the store as a Cert: path' {
        $Thumbprint = New-ArchivedCertificate
        Test-Listed -Thumbprint $Thumbprint | Should -BeFalse

        Undo-CertificateArchival -Thumbprint $Thumbprint -CertStoreLocation 'Cert:\CurrentUser\My'

        Assert-Listed -Thumbprint $Thumbprint
    }

    It 'restores an archived certificate, given the store as an X509Store' {
        $Thumbprint = New-ArchivedCertificate
        $Store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')

        Undo-CertificateArchival -Thumbprint $Thumbprint -CertStoreLocation $Store -ErrorAction Stop

        Assert-Listed -Thumbprint $Thumbprint
    }

    It 'restores an archived certificate, given the Cert: path <Path>' -ForEach @(
        @{ Path = 'Cert:\CurrentUser\My\' }
        @{ Path = 'cert:\currentuser\my' }
    ) {
        $Thumbprint = New-ArchivedCertificate

        Undo-CertificateArchival -Thumbprint $Thumbprint -CertStoreLocation $Path -ErrorAction Stop

        Assert-Listed -Thumbprint $Thumbprint
    }

    It 'rejects <Path>, which does not name a store, with a clear error' -ForEach @(
        @{ Path = 'Cert:\' }
        @{ Path = 'Cert:\CurrentUser' }
        @{ Path = 'Cert:\CurrentUser\' }
        @{ Path = 'Cert:\Elsewhere\My' }
        @{ Path = 'Cert:\CurrentUser\My\85CF977C7E32CE808E9D92C61FDB9A43437DC4A2' }
        @{ Path = 'Cert:\CurrentUser\\My' }
    ) {
        $Thrown = $null
        try {
            Undo-CertificateArchival -Thumbprint ('0' * 40) -CertStoreLocation $Path
        } catch {
            $Thrown = $_
        }

        $Thrown | Should -Not -BeNullOrEmpty
        $Thrown.FullyQualifiedErrorId | Should -Be 'InvalidCertStorePath,Undo-CertificateArchival'
        $Thrown.CategoryInfo.Category | Should -Be 'InvalidArgument'
        $Thrown.Exception.Message | Should -BeLike "'$Path' is not a certificate store path.*Cert:\CurrentUser\My."
    }

    It 'fails for a store that does not exist, and does not create it' {
        $Name = "PesterNoSuchStore-$([Guid]::NewGuid())"

        { Undo-CertificateArchival -Thumbprint ('0' * 40) -CertStoreLocation "Cert:\CurrentUser\$Name" } |
            Should -Throw

        Test-Path -LiteralPath "Cert:\CurrentUser\$Name" | Should -BeFalse
    }

    It 'leaves the store alone for a thumbprint it does not contain' {
        $Before = @(Get-ChildItem -Path Cert:\CurrentUser\My).Count

        { Undo-CertificateArchival -Thumbprint ('0' * 40) -CertStoreLocation 'Cert:\CurrentUser\My' `
                -ErrorAction Stop } |
            Should -Not -Throw

        @(Get-ChildItem -Path Cert:\CurrentUser\My).Count | Should -Be $Before
    }

    # Skipped in an elevated session, where the refusal under test cannot happen.
    It 'refuses the LocalMachine store <Path> without elevation' -ForEach @(
        @{ Path = 'Cert:\LocalMachine\My' }
        @{ Path = 'Cert:\LocalMachine\My\' }
    ) -Skip:(
        [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        { Undo-CertificateArchival -Thumbprint ('0' * 40) -CertStoreLocation $Path -ErrorAction Stop } |
            Should -Throw '*Elevation*'
    }

    It 'rejects a thumbprint that is not 40 hex characters' {
        { Undo-CertificateArchival -Thumbprint 'ABC' -CertStoreLocation 'Cert:\CurrentUser\My' } |
            Should -Throw -ErrorId 'ParameterArgumentValidationError,Undo-CertificateArchival'
    }
}
