function Get-ESTCACertificate {
    <#
    .SYNOPSIS
    Retrieves the CA Certificates from an Enrollment over Secure Transport (EST, RFC 7030) Server.

    .DESCRIPTION
    Calls the "cacerts" Operation of an EST Server and returns the CA Certificates it distributes.
    The former Name Get-ESTCACertificates still works as an Alias, but is deprecated.

    .OUTPUTS
    System.Security.Cryptography.X509Certificates.X509Certificate2. The CA Certificates. When the Server answers with
    a Status Code other than 200, its Web Response is returned instead.

    .EXAMPLE
    Get-ESTCACertificate -ComputerName "testrfc7030.com" -Port 8443

    Retrieves the CA Certificates from an EST Server listening on Port 8443.
    #>
    [cmdletbinding()]
    [Alias("Get-ESTCACertificates")]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    [OutputType([Microsoft.PowerShell.Commands.WebResponseObject])]
    param(
        # The Host name of the EST Server.
        [Parameter(Mandatory = $True)]
        [String]
        $ComputerName,

        # The TCP Port of the EST Server. Defaults to 443.
        [Parameter(Mandatory = $False)]
        [ValidateRange(1, 65535)]
        [Int]
        $Port = 443,

        # The Path of the EST Endpoint on the Server. Defaults to ".well-known/est".
        [Parameter(Mandatory = $False)]
        [ValidateNotNullOrEmpty()]
        [String]
        $Suffix = ".well-known/est"
    )

    begin {

        # This hides the Status Indicators of the Invoke-WebRequest Calls later on
        $ProgressPreference = "SilentlyContinue"
    }

    process {

        $Response = Invoke-WebRequest -Uri "https://${ComputerName}:${Port}/${Suffix}/cacerts" -UseBasicParsing

        if ($Response.StatusCode -ne 200) {
            $Response
            return
        }

        # Only the media type counts - servers differ in the parameters they add (e.g. smime-type=certs-only) and how
        # they space them
        $MediaType = ("$($Response.Headers["Content-Type"])" -split ";")[0].Trim()

        if ($MediaType -ne "application/pkcs7-mime") {
            Write-Error "Got response as $($Response.Headers["Content-Type"]), which is not compliant to RFC 7030."
            return
        }

        <#
        RFC 7030 4.1.3.
        A successful response MUST be a certs-only CMC Simple PKI Response,
        as defined in [RFC5272], containing the certificates described in the
        following paragraph. The HTTP content-type of "application/pkcs7-mime" is used.
        #>

        <#
        RFC 5272 4.1
        Clients MUST be able to process the Simple PKI Response. The Simple
        PKI Response consists of a SignedData with no EncapsulatedContentInfo and no SignerInfo.
        #>

        $SimplePkiResponse = New-Object -TypeName Security.Cryptography.Pkcs.SignedCms
        $SimplePkiResponse.Decode([Convert]::Frombase64String(
                [System.Text.Encoding]::ASCII.GetString($Response.Content).Replace("`n", [String]::Empty)))
        $SimplePkiResponse.Certificates
    }
}
