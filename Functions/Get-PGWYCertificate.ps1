function Get-PGWYCertificate {
    <#
    .SYNOPSIS
    Allows for Submission of a Certificate Request to a Nexus Certificate Manager (CM) REST API.

    .NOTES
    API documentation is to be found at https://doc.nexusgroup.com/pub/certificate-manager-cm-rest-api

    .OUTPUTS
    System.Security.Cryptography.X509Certificates.X509Certificate2 when the CM API issues the Certificate, otherwise
    the Web Response of the CM API.

    .EXAMPLE
    New-CertificateRequest -Subject "CN=Test" |
        Get-PGWYCertificate -ComputerName "cm01.mydomain.local" -ClientCertificate $Thumbprint

    Submits a Certificate Request to the CM API, authenticating with the vRO Certificate whose Thumbprint is in
    $Thumbprint.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    [OutputType([Microsoft.PowerShell.Commands.WebResponseObject])]
    param (

        # The BASE64 encoded Certificate Request to be submitted to the Nexus CM.
        [Parameter(Mandatory = $True, ValuefromPipeline = $True)]
        [ValidateNotNullOrEmpty()]
        [String]
        $CertificateRequest,

        # The Host name of the CM API endpoint.
        [Parameter(Mandatory = $True)]
        [String]
        $ComputerName,

        # The TCP Port of the CM API endpoint. Defaults to 8444.
        [Parameter(Mandatory = $False)]
        [ValidateRange(1, 65535)]
        [Int]
        $Port = 8444,

        # The URI suffix of the CM API endpoint to be used. Should end with "pkcs10".
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [String]
        $Suffix = "api/pkcs10",

        # The virtual Registration Officer (vRO) certificate to authenticate to the CM API.
        [Parameter(Mandatory = $True)]
        [ValidatePattern("^[0-9a-fA-F]{40}$")]
        [String]
        $ClientCertificate,

        # The virtual Registration Officer (vRO) certificate to sign certificate requests prior to submission to the CM
        # API.
        # If CM API requires a signature and this is not specified, we try to sign with the ClientCertificate.
        [Parameter(Mandatory = $False)]
        [ValidatePattern("^[0-9a-fA-F]{40}$")]
        [String]
        $SignerCertificate
    )

    process {

        $Response = Invoke-PGWYPKCS10Operation `
            -Uri "https://$($ComputerName):$($Port)/$($Suffix)" `
            -CertificateRequest $(, [System.Convert]::FromBase64String(
                (ConvertFrom-PemToBase64 -String $CertificateRequest))) `
            -ClientCertificate $(Get-CertificateByThumbprint -Thumbprint $ClientCertificate)

        $ApiResponse = $Response.Content | ConvertFrom-Json

        # Neither an issued certificate nor every JSON answer carries a msg, so look for it before reading it
        $ApiMessage = $null
        if ($null -ne $ApiResponse -and $ApiResponse.PSObject.Properties['msg']) {
            $ApiMessage = $ApiResponse.msg
        }

        if ($ApiMessage -eq "Sign request and send again") {

            if (-not $SignerCertificate) {
                $SignerCertificate = $ClientCertificate
            }

            $SignedData = New-SignedCmsMessage `
                -DataToSign $(, $([Convert]::FromBase64String($ApiResponse.DataToSign))) `
                -SignerCertificate $(Get-CertificateByThumbprint -Thumbprint $SignerCertificate)

            $Response = Invoke-PGWYPKCS10Operation `
                -Uri "https://$($ComputerName):$($Port)/$($Suffix)" `
                -CertificateRequest $(, [System.Convert]::FromBase64String(
                    (ConvertFrom-PemToBase64 -String $CertificateRequest))) `
                -ClientCertificate $(Get-CertificateByThumbprint -Thumbprint $ClientCertificate) `
                -SignedData $(, $SignedData)
        }

        if ($Response.Headers["Content-Type"] -eq "application/pkix-cert") {

            $Certificate = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2(
                , [byte[]]$Response.Content)
            return $Certificate
        }

        # Dump Response in failure case
        $Response
    }
}
