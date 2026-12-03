BeforeAll {
    $script:Module = Import-Module (Join-Path $PSScriptRoot '..\..\PSCertificateEnrollment.psd1') -Force -PassThru
    $script:ReadmePath = Join-Path $PSScriptRoot '..\..\README.md'

    # Commands the examples may use that neither the module nor a Microsoft.PowerShell.* module provides, so
    # Get-Command can't be relied on to find them on the CI runner. Their parameters are not checked.
    $script:AllowedExternalCommands = @(
        'Install-Module' # PowerShellGet: the installation instructions
    )

    function Get-ReadmeCodeBlock {
        <#
        .SYNOPSIS
        Returns each PowerShell code block of a Markdown file with the line number of its opening fence.
        #>
        [CmdletBinding()]
        [OutputType([pscustomobject])]
        param([string] $Path)

        $lines = @(Get-Content -LiteralPath $Path -Encoding UTF8)
        $fence = $null
        $code = $null
        for ($index = 0; $index -lt $lines.Count; $index++) {
            $line = $lines[$index]
            if ($null -eq $fence) {
                if ($line -match '^\s*```\s*(powershell|pwsh|ps1|ps)\s*$') {
                    $fence = $index + 1
                    $code = [System.Collections.Generic.List[string]]::new()
                }
            } elseif ($line -match '^\s*```\s*$') {
                [pscustomobject]@{ FenceLine = $fence; Code = $code -join "`n" }
                $fence = $null
            } else {
                $code.Add($line)
            }
        }
    }

    function Resolve-ReadmeCommand {
        <#
        .SYNOPSIS
        Resolves a command name to the module's command (through its aliases) or to a Microsoft.PowerShell.* command.
        #>
        [CmdletBinding()]
        [OutputType([System.Management.Automation.CommandInfo])]
        param([string] $Name)

        if ($script:Module.ExportedCommands.ContainsKey($Name)) {
            $command = $script:Module.ExportedCommands[$Name]
            if ($command -is [System.Management.Automation.AliasInfo]) {
                return $command.ResolvedCommand
            }
            return $command
        }
        Get-Command -Name $Name -CommandType Cmdlet, Function -ErrorAction SilentlyContinue |
            Where-Object { $_.ModuleName -like 'Microsoft.PowerShell.*' } |
            Select-Object -First 1
    }

    function Resolve-ReadmeParameter {
        <#
        .SYNOPSIS
        Returns the parameters a parameter name binds to, as PowerShell binds it: an exact name or alias wins,
        otherwise every parameter whose name or alias starts with it.
        #>
        [CmdletBinding()]
        [OutputType([System.Management.Automation.ParameterMetadata])]
        param([System.Management.Automation.CommandInfo] $Command, [string] $Name)

        $parameters = @($Command.Parameters.Values)
        $exact = @($parameters | Where-Object { $_.Name -eq $Name -or $_.Aliases -contains $Name })
        if ($exact.Count -gt 0) {
            return $exact
        }
        $parameters | Where-Object {
            $candidates = @($_.Name) + @($_.Aliases)
            $prefixed = @($candidates | Where-Object {
                    $_.StartsWith($Name, [System.StringComparison]::OrdinalIgnoreCase)
                })
            $prefixed.Count -gt 0
        }
    }

    function Get-LiteralValue {
        <#
        .SYNOPSIS
        Returns the literal strings of an argument, or nothing when the argument is not made of literals only.
        #>
        [CmdletBinding()]
        [OutputType([string])]
        param([System.Management.Automation.Language.Ast] $Argument)

        if ($Argument -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $Argument.Value
        } elseif ($Argument -is [System.Management.Automation.Language.ArrayLiteralAst]) {
            $elements = @($Argument.Elements)
            $nonLiteral = @($elements | Where-Object {
                    $_ -isnot [System.Management.Automation.Language.StringConstantExpressionAst]
                })
            if ($nonLiteral.Count -eq 0) {
                $elements | ForEach-Object { $_.Value }
            }
        }
    }

    function Get-ReadmeProblem {
        <#
        .SYNOPSIS
        Checks every command in the README's PowerShell code blocks, without running any of them.
        #>
        [CmdletBinding()]
        [OutputType([pscustomobject])]
        param([string] $Path)

        foreach ($block in @(Get-ReadmeCodeBlock -Path $Path)) {
            $tokens = $null
            $parseErrors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($block.Code, [ref] $tokens,
                [ref] $parseErrors)
            foreach ($parseError in @($parseErrors)) {
                [pscustomobject]@{
                    Kind    = 'Syntax'
                    Message = "README.md line $($block.FenceLine + $parseError.Extent.StartLineNumber): " +
                    "does not parse: $($parseError.Message)"
                }
            }

            $commandAsts = @($ast.FindAll({
                        param($node)
                        $node -is [System.Management.Automation.Language.CommandAst]
                    }, $true))
            foreach ($commandAst in $commandAsts) {
                $name = $commandAst.GetCommandName()
                if (-not $name) {
                    continue
                }
                $where = "README.md line $($block.FenceLine + $commandAst.Extent.StartLineNumber): $name"
                if ($script:AllowedExternalCommands -contains $name) {
                    continue
                }
                $command = Resolve-ReadmeCommand -Name $name
                if (-not $command) {
                    [pscustomobject]@{
                        Kind    = 'Command'
                        Message = "${where}: neither exported by the module nor a known built-in command"
                    }
                    continue
                }

                $elements = @($commandAst.CommandElements)
                for ($index = 1; $index -lt $elements.Count; $index++) {
                    $element = $elements[$index]
                    if ($element -isnot [System.Management.Automation.Language.CommandParameterAst]) {
                        continue
                    }
                    $parameterName = $element.ParameterName
                    $where = "README.md line $($block.FenceLine + $element.Extent.StartLineNumber): " +
                    "$name -$parameterName"
                    $bound = @(Resolve-ReadmeParameter -Command $command -Name $parameterName)
                    if ($bound.Count -eq 0) {
                        [pscustomobject]@{
                            Kind    = 'Parameter'
                            Message = "${where}: $name has no such parameter"
                        }
                        continue
                    }
                    if ($bound.Count -gt 1) {
                        [pscustomobject]@{
                            Kind    = 'Parameter'
                            Message = "${where}: ambiguous, matches $(($bound | ForEach-Object { $_.Name }) -join ', ')"
                        }
                        continue
                    }

                    $parameter = $bound[0]
                    $argument = $element.Argument
                    # A parameter that is not a switch takes the next element as its value, unless written -Name:value
                    $takesNext = $null -eq $argument -and -not $parameter.SwitchParameter -and
                    $index + 1 -lt $elements.Count -and
                    $elements[$index + 1] -isnot [System.Management.Automation.Language.CommandParameterAst]
                    if ($takesNext) {
                        $index++
                        $argument = $elements[$index]
                    }
                    $validateSet = $parameter.Attributes |
                        Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } |
                        Select-Object -First 1
                    if ($null -eq $argument -or $null -eq $validateSet) {
                        continue
                    }
                    $comparison = if ($validateSet.IgnoreCase) { 'OrdinalIgnoreCase' } else { 'Ordinal' }
                    foreach ($value in @(Get-LiteralValue -Argument $argument)) {
                        $allowed = @($validateSet.ValidValues | Where-Object {
                                [string]::Equals($_, $value, [System.StringComparison] $comparison)
                            })
                        if ($allowed.Count -eq 0) {
                            [pscustomobject]@{
                                Kind    = 'Value'
                                Message = "${where}: '$value' is not one of $($validateSet.ValidValues -join ', ')"
                            }
                        }
                    }
                }
            }
        }
    }

    $script:CodeBlocks = @(Get-ReadmeCodeBlock -Path $script:ReadmePath)
    $script:Problems = @(Get-ReadmeProblem -Path $script:ReadmePath)
}

Describe 'README.md' {
    Context 'when its PowerShell examples are parsed' {
        It 'has PowerShell examples to check' {
            $script:CodeBlocks.Count | Should -BeGreaterThan 0
        }

        It 'contains only examples that parse' {
            $syntax = @($script:Problems | Where-Object { $_.Kind -eq 'Syntax' } | ForEach-Object { $_.Message })
            $syntax -join [Environment]::NewLine | Should -BeNullOrEmpty
        }

        It 'uses only commands the module exports or PowerShell ships' {
            $commands = @($script:Problems | Where-Object { $_.Kind -eq 'Command' } | ForEach-Object { $_.Message })
            $commands -join [Environment]::NewLine | Should -BeNullOrEmpty
        }

        It 'uses only parameters the commands have' {
            $parameters = @($script:Problems | Where-Object { $_.Kind -eq 'Parameter' } | ForEach-Object { $_.Message })
            $parameters -join [Environment]::NewLine | Should -BeNullOrEmpty
        }

        It 'passes only values a ValidateSet allows' {
            $values = @($script:Problems | Where-Object { $_.Kind -eq 'Value' } | ForEach-Object { $_.Message })
            $values -join [Environment]::NewLine | Should -BeNullOrEmpty
        }
    }
}
