function New-IssuancePoliciesExtension {
    <#
    .SYNOPSIS
    Returns the BASE64-encoded Certificate Policies (Issuance Policies) Extension.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory only, changes no state.')]
    [CmdletBinding()]
    [OutputType([System.String])]
    param(
        # One or more Issuance Policies, identified by their Object Identifier.
        [Alias("IssuancePolicy")]
        [Parameter(Mandatory = $true)]
        [ValidatePattern("^([0-2])((\.0)|(\.[1-9][0-9]*))*$")]
        [String[]]
        $IssuancePolicies
    )

    $IssuancePoliciesExtension = New-Object -ComObject X509Enrollment.CX509ExtensionCertificatePolicies
    $IssuancePolicyOids = New-Object -ComObject X509Enrollment.CCertificatePolicies.1

    try {

        $IssuancePolicies | Sort-Object -Unique | ForEach-Object -Process {

            $IssuancePolicyOid = New-Object -ComObject X509Enrollment.CObjectId
            $IssuancePolicyOid.InitializeFromValue($_)

            $CertificatePolicy = New-Object -ComObject X509Enrollment.CCertificatePolicy
            $CertificatePolicy.Initialize($IssuancePolicyOid)
            $IssuancePolicyOids.Add($CertificatePolicy)

            $CertificatePolicy | Unregister-ComObject
            $IssuancePolicyOid | Unregister-ComObject
        }

        $IssuancePoliciesExtension.InitializeEncode($IssuancePolicyOids)

        return $IssuancePoliciesExtension.RawData($EncodingType.XCN_CRYPT_STRING_BASE64)
    } finally {
        $IssuancePoliciesExtension | Unregister-ComObject
        $IssuancePolicyOids | Unregister-ComObject
    }
}
