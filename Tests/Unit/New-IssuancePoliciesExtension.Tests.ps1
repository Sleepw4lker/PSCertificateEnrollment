BeforeAll {
    Import-Module "$PSScriptRoot\..\..\PSCertificateEnrollment.psd1" -Force
}

AfterAll {
    Remove-Module -Name PSCertificateEnrollment -Force -ErrorAction SilentlyContinue
}

Describe 'New-IssuancePoliciesExtension' {

    It 'encodes a single policy as a SEQUENCE of one PolicyInformation' {
        InModuleScope PSCertificateEnrollment {
            $Result = [BitConverter]::ToString([Convert]::FromBase64String(
                    (New-IssuancePoliciesExtension -IssuancePolicies '2.5.29.32.0'))) -replace '-'

            # 30 08                              SEQUENCE (CertificatePolicies)
            #   30 06                            SEQUENCE (PolicyInformation)
            #     06 04 551D2000                 OID 2.5.29.32.0 (anyPolicy)
            $Result | Should -Be '300830060604551D2000'
        }
    }

    It 'sorts and removes duplicates' {
        InModuleScope PSCertificateEnrollment {
            $Base64 = New-IssuancePoliciesExtension `
                -IssuancePolicies '2.5.29.32.0', '1.3.6.1.4.1.311.21.8.1.1', '2.5.29.32.0'
            $Result = [BitConverter]::ToString([Convert]::FromBase64String($Base64)) -replace '-'

            # 30 17                              SEQUENCE (CertificatePolicies)
            #   30 0D                            SEQUENCE (PolicyInformation)
            #     06 0B 2B0601040182371508 0101  OID 1.3.6.1.4.1.311.21.8.1.1
            #   30 06                            SEQUENCE (PolicyInformation)
            #     06 04 551D2000                 OID 2.5.29.32.0 (anyPolicy)
            $Result | Should -Be '3017300D060B2B0601040182371508010130060604551D2000'
        }
    }

    It 'accepts the IssuancePolicy alias' {
        InModuleScope PSCertificateEnrollment {
            $Result = [BitConverter]::ToString(
                [Convert]::FromBase64String((New-IssuancePoliciesExtension -IssuancePolicy '2.5.29.32.0'))) -replace '-'

            $Result | Should -Be '300830060604551D2000'
        }
    }

    It 'rejects the malformed Object Identifier <Value>' -TestCases @(
        @{ Value = '1.2.abc' }
        @{ Value = '01.2' }
        @{ Value = '3.1' }
    ) {
        param($Value)

        InModuleScope PSCertificateEnrollment -Parameters @{ Value = $Value } {
            { New-IssuancePoliciesExtension -IssuancePolicies $Value } | Should -Throw
        }
    }
}
