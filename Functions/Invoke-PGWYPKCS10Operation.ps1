function Invoke-PGWYPKCS10Operation {
    <#
    .SYNOPSIS
    Posts a PKCS#10 Certificate Request, and optionally its Signature, to the pkcs10 Endpoint of a Nexus Certificate
    Manager (CM) REST API.
    #>
    [CmdletBinding()]
    [OutputType([Microsoft.PowerShell.Commands.WebResponseObject])]
    param (
        # The URI of the pkcs10 Endpoint.
        [Parameter(Mandatory = $True)]
        [ValidateNotNullOrEmpty()]
        [String]
        $Uri,

        # The DER-encoded Certificate Request.
        [Parameter(Mandatory = $True)]
        [Byte[]]
        $CertificateRequest,

        # The virtual Registration Officer (vRO) Certificate to authenticate to the CM API.
        [Parameter(Mandatory = $True)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]
        $ClientCertificate,

        # The CMS Signature over the Data the CM API asked to be signed.
        [Parameter(Mandatory = $False)]
        [Byte[]]
        $SignedData
    )

    # This hides the Status Indicators of the Invoke-WebRequest Calls later on
    $ProgressPreference = "SilentlyContinue"

    $Boundary = [System.Guid]::NewGuid().ToString()

    $Body = New-Object -TypeName System.Collections.ArrayList

    $Body.AddRange(
        @(
            "--$Boundary",
            "Content-Type: application/pkcs10; charset=utf-8",
            "Content-Disposition: form-data; name=`"pkcs10`"`r`n",
            [System.Convert]::ToBase64String($CertificateRequest, [Base64FormattingOptions]::InsertLineBreaks)
        )
    )

    if ($SignedData) {

        $Body.AddRange(
            @(
                "--$Boundary",
                "Content-Type: application/octet-stream; charset=utf-8",
                "Content-Disposition: form-data; name=`"signature`"`r`n",
                [System.Convert]::ToBase64String($SignedData, [Base64FormattingOptions]::InsertLineBreaks)
            )
        )
    }

    [void]$Body.Add("--$Boundary--`r`n")

    $Arguments = @{
        Uri             = $Uri
        Headers         = @{
            "Accept"       = "application/pkix-cert"
            "Content-Type" = "multipart/form-data; boundary=$Boundary"
        }
        Method          = "POST"
        Body            = ($Body -join "`r`n")
        Certificate     = $ClientCertificate
        UseBasicParsing = $True
    }

    return Invoke-WebRequest @Arguments
}
