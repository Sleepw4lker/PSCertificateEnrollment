function Get-ESTCertificate {
    <#
    .SYNOPSIS
    Requests a Certificate from an Enrollment over Secure Transport (EST, RFC 7030) Server.

    .DESCRIPTION
    Submits a Certificate Request to the "simpleenroll" Operation of an EST Server, or with -RenewalCertificate, to its
    "simplereenroll" Operation, and returns the issued Certificate.

    .OUTPUTS
    System.Security.Cryptography.X509Certificates.X509Certificate2. The issued Certificate. When the Server answers
    with a Status Code other than 200, its Web Response is returned instead.

    .EXAMPLE
    $Certificate = New-CertificateRequest -Subject "CN=Test" |
        Get-ESTCertificate -ComputerName "testrfc7030.com" -Port 8443 -Credential (Get-Credential)
    $Certificate | Install-IssuedCertificate

    Requests a Certificate with HTTP Basic Authentication and installs it.

    .EXAMPLE
    $RenewalCertificate = Get-ChildItem -Path Cert:\CurrentUser\My\85CF977C7E32CE808E9D92C61FDB9A43437DC4A2
    New-CertificateRequest -Subject "CN=Test" |
        Get-ESTCertificate -ComputerName "est01.mydomain.local" -RenewalCertificate $RenewalCertificate

    Renews a Certificate, authenticating with the Certificate that is being renewed.
    #>
    [cmdletbinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    [OutputType([Microsoft.PowerShell.Commands.WebResponseObject])]
    param(
        # The BASE64 encoded Certificate Request to be submitted to the EST Server.
        [Parameter(Mandatory = $True, ValuefromPipeline = $True)]
        [ValidateNotNullOrEmpty()]
        [String]
        $CertificateRequest,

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
        $Suffix = ".well-known/est",

        # Credential for HTTP Basic Authentication. Not used together with -RenewalCertificate.
        [Parameter(Mandatory = $False)]
        [System.Management.Automation.PSCredential]
        $Credential,

        # The Certificate to renew. Authenticates the Request with this Certificate (TLS Client Authentication) and
        # uses the "simplereenroll" Operation.
        [Parameter(Mandatory = $False)]
        [ValidateScript({
                # Read from a certificate store: one built in memory has no PSParentPath at all
                ($_.HasPrivateKey) -and ($_.PSObject.Properties['PSParentPath']) -and ($null -ne $_.PSParentPath)
            })]
        [Security.Cryptography.X509Certificates.X509Certificate2]
        $RenewalCertificate
    )

    begin {

        # This hides the Status Indicators of the Invoke-WebRequest Calls later on
        $ProgressPreference = "SilentlyContinue"
    }

    process {

        <#
        RFC 7030 4.2.1
        When HTTPS POSTing to /simpleenroll, the client MUST include a Simple PKI Request as specified in CMC [RFC5272],
        Section 3.1 (i.e., a PKCS#10 Certification Request [RFC2986]).
        The HTTP content-type of "application/pkcs10" is used here. The format of the message is as specified in
        [RFC5967] with a Content-Transfer-Encoding of "base64" [RFC2045].
        #>

        $Headers = @{
            "Content-Type"              = "application/pkcs10"
            "Content-Transfer-Encoding" = "base64"
        }

        if ($Credential -and (-not $RenewalCertificate)) {

            <#
            RFC 7030 3.2.3
            A client MAY set the username to the empty string ("") if it is presenting a password that is not associated
            with a username.
            #>

            $Username = $Credential.UserName

            # Zero the unmanaged copy of the password again as soon as it has been read
            $PasswordBstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Credential.Password)
            try {
                $Password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($PasswordBstr)
            } finally {
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($PasswordBstr)
            }

            $EncodedCredentials = [System.Convert]::ToBase64String(
                [System.Text.Encoding]::ASCII.GetBytes("$($Username):$($Password)"))

            $Headers.Add("Authorization", "Basic $EncodedCredentials")

        }

        $Arguments = @{
            UseBasicParsing = $True
            Method          = "POST"
            Headers         = $Headers
            Body            = (ConvertFrom-PemToBase64 -String $CertificateRequest)
        }

        <#
        RFC 7030 4.2

        EST clients request a certificate from the EST server with an HTTPS
        POST using the operation path value of "/simpleenroll". EST clients
        request a renew/rekey of existing certificates with an HTTP POST
        using the operation path value of "/simplereenroll". EST servers
        MUST support the /simpleenroll and /simplereenroll functions.

        It is RECOMMENDED that a client obtain the current CA certificates,
        as described in Section 4.1, before performing certificate request
        functions. This ensures that the client will be able to validate the
        EST server certificate. The client MUST authenticate the EST server
        as specified in Section 3.3.1 if certificate-based authentication is
        used or Section 3.3.3 if the optional certificate-less authentication
        is used. The client MUST verify the authorization of the EST server
        as specified in Section 3.6.
        #>

        if ($RenewalCertificate) {
            $Arguments.Add("Uri", "https://${ComputerName}:${Port}/${Suffix}/simplereenroll")
            $Arguments.Add("Certificate", $RenewalCertificate)
        } else {
            $Arguments.Add("Uri", "https://${ComputerName}:${Port}/${Suffix}/simpleenroll")
        }

        $Response = Invoke-WebRequest @Arguments

        <#
        RFC 7030 4.2.3
        If the enrollment is successful, the server response MUST contain an HTTP 200 response code with a content-type
        of "application/pkcs7-mime".
        #>

        # Error 401: Unauthorized The server was unable to authorize the request. - e.g. when credentials are wrong
        # Error 400: Bad Request Invalid or corrupted pkcs10 request. - e.g when input is no valid CSR
        if ($Response.StatusCode -ne 200) {
            $Response
            return
        }

        <#
        A successful response MUST be a certs-only CMC Simple PKI Response, as defined in [RFC5272], containing only the
        certificate that was issued. The HTTP content-type of "application/pkcs7-mime" with an smime-type parameter
        "certs-only" is used, as specified in [RFC5273].
        #>

        # Only the media type counts - servers differ in the parameters they add and how they space them
        $MediaType = ("$($Response.Headers["Content-Type"])" -split ";")[0].Trim()

        if ($MediaType -ne "application/pkcs7-mime") {
            Write-Error "Got response as $($Response.Headers["Content-Type"]), which is not compliant to RFC 7030."
            return
        }

        $SimplePkiResponse = New-Object -TypeName Security.Cryptography.Pkcs.SignedCms
        $SimplePkiResponse.Decode([Convert]::Frombase64String(
                [System.Text.Encoding]::ASCII.GetString($Response.Content).Replace("`n", [String]::Empty)))
        $SimplePkiResponse.Certificates
    }
}
