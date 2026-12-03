function New-ApplicationPoliciesExtension {
    <#
    .SYNOPSIS
    Returns the BASE64-encoded Application Policies Extension.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory only, changes no state.')]
    [CmdletBinding()]
    [OutputType([System.String])]
    param(
        # One or more Application Policies, identified by their Friendly Name.
        [Alias("ApplicationPolicy")]
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            "EnrollmentAgent",
            "ClientAuthentication",
            "CodeSigning",
            "LifeTimeSigning",
            "DocumentSigning",
            "DocumentEncryption",
            "EncryptingFileSystem",
            "FileRecovery",
            "IPSecEndSystem",
            "IPSecIKEIntermediate",
            "IPSecTunnelEndpoint",
            "IPSecUser",
            "KeyRecovery",
            "KDCAuthentication",
            "SecureEmail",
            "ServerAuthentication",
            "SmartCardLogon",
            "TimeStamping",
            "OCSPSigning",
            "RemoteDesktopAuthentication",
            "PrivateKeyArchival"
        )]
        [String[]]
        $ApplicationPolicies
    )

    $ApplicationPoliciesExtension = New-Object -ComObject X509Enrollment.CX509ExtensionMSApplicationPolicies

    try {

        $ApplicationPolicyOids = New-Object -ComObject X509Enrollment.CCertificatePolicies.1

        # Get-Unique is case-sensitive but ValidateSet is not, so dedupe with Sort-Object -Unique instead
        $ApplicationPolicies | Sort-Object -Unique | ForEach-Object -Process {

            $ApplicationPolicyOid = New-Object -ComObject X509Enrollment.CObjectId
            $ApplicationPolicyOid.InitializeFromValue($EkuNameToOidTable[$_])

            $CertificatePolicy = New-Object -ComObject X509Enrollment.CCertificatePolicy
            $CertificatePolicy.Initialize($ApplicationPolicyOid)
            $ApplicationPolicyOids.Add($CertificatePolicy)

            $CertificatePolicy | Unregister-ComObject
            $ApplicationPolicyOid | Unregister-ComObject
        }

        $ApplicationPoliciesExtension.InitializeEncode($ApplicationPolicyOids)

        return $ApplicationPoliciesExtension.RawData($EncodingType.XCN_CRYPT_STRING_BASE64)
    } finally {
        $ApplicationPoliciesExtension | Unregister-ComObject
    }
}
