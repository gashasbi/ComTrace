[CmdletBinding()]
param(
    [string]$BaselinePath,
    [string]$CandidatePath,
    [switch]$SelfTest
)

$ErrorActionPreference = "Stop"

function Get-ObjectPropertyNames {
    param([object]$Value)
    if ($null -eq $Value) {
        return @()
    }
    return @($Value.PSObject.Properties | ForEach-Object { $_.Name })
}

function Compare-PublicApiAbi {
    param(
        [object]$Baseline,
        [object]$Candidate
    )

    $errors = New-Object 'System.Collections.Generic.List[string]'
    $warnings = New-Object 'System.Collections.Generic.List[string]'

    if ($Baseline.manifest_format -ne 1 -or $Candidate.manifest_format -ne 1 -or
        $Baseline.layout.manifest_format -ne 1 -or $Candidate.layout.manifest_format -ne 1) {
        [void]$errors.Add("Unsupported or missing ABI manifest format.")
        return [pscustomobject]@{ Errors = @($errors); Warnings = @($warnings); AddedTypes = @(); AddedFunctions = @() }
    }

    if ($null -eq $Baseline.layout.analysis_schema -or $null -eq $Candidate.layout.analysis_schema -or
        [string]$Baseline.layout.analysis_schema.id -cne [string]$Candidate.layout.analysis_schema.id -or
        [string]$Baseline.layout.analysis_schema.version -cne [string]$Candidate.layout.analysis_schema.version) {
        [void]$errors.Add("Public analysis schema identifier or version changed.")
    }

    if (-not [string]::IsNullOrWhiteSpace([string]$Baseline.msvc_toolset_version) -and
        -not [string]::IsNullOrWhiteSpace([string]$Candidate.msvc_toolset_version) -and
        [string]$Baseline.msvc_toolset_version -cne [string]$Candidate.msvc_toolset_version) {
        [void]$warnings.Add("MSVC toolset changed: $($Baseline.msvc_toolset_version) -> $($Candidate.msvc_toolset_version). Review the supported toolchain/CRT contract.")
    }

    foreach ($field in @("architecture", "pointer_size", "size_t_size", "long_size", "guid_size")) {
        $before = [string]$Baseline.layout.target.$field
        $after = [string]$Candidate.layout.target.$field
        if ($before -ne $after) {
            [void]$errors.Add("Target ABI property changed: $field ($before -> $after).")
        }
    }

    $baselineTypes = Get-ObjectPropertyNames $Baseline.layout.types
    $candidateTypes = Get-ObjectPropertyNames $Candidate.layout.types
    foreach ($typeName in $baselineTypes) {
        $candidateTypeProperty = $Candidate.layout.types.PSObject.Properties[$typeName]
        if ($null -eq $candidateTypeProperty) {
            [void]$errors.Add("Public type was removed: $typeName.")
            continue
        }

        $beforeType = $Baseline.layout.types.PSObject.Properties[$typeName].Value
        $afterType = $candidateTypeProperty.Value
        if ([string]$beforeType.size -ne [string]$afterType.size -or
            [string]$beforeType.alignment -ne [string]$afterType.alignment) {
            [void]$errors.Add("Public type size or alignment changed: $typeName.")
        }

        $beforeFields = @($beforeType.fields)
        $afterFields = @($afterType.fields)
        if ($beforeFields.Count -ne $afterFields.Count) {
            [void]$errors.Add("Public field inventory changed: $typeName ($($beforeFields.Count) -> $($afterFields.Count)).")
        }
        $fieldCount = [Math]::Min($beforeFields.Count, $afterFields.Count)
        for ($fieldIndex = 0; $fieldIndex -lt $fieldCount; $fieldIndex++) {
            if ([string]$beforeFields[$fieldIndex].name -cne [string]$afterFields[$fieldIndex].name) {
                [void]$errors.Add("Public field order changed: $typeName at index $fieldIndex.")
            }
        }
        foreach ($beforeField in $beforeFields) {
            $afterField = $afterFields | Where-Object { $_.name -eq $beforeField.name } | Select-Object -First 1
            if ($null -eq $afterField) {
                [void]$errors.Add("Public field was removed: $typeName.$($beforeField.name).")
                continue
            }
            if ([string]$beforeField.offset -ne [string]$afterField.offset -or
                [string]$beforeField.size -ne [string]$afterField.size) {
                [void]$errors.Add("Public field layout changed: $typeName.$($beforeField.name).")
            }
        }
    }

    $beforeEnum = $Baseline.layout.analysis_status
    $afterEnum = $Candidate.layout.analysis_status
    if ($null -eq $afterEnum) {
        [void]$errors.Add("Public enum layout was removed: COMTRACE_ANALYSIS_STATUS.")
    }
    else {
        if ([string]$beforeEnum.size -ne [string]$afterEnum.size -or
            [string]$beforeEnum.alignment -ne [string]$afterEnum.alignment) {
            [void]$errors.Add("Public enum size or alignment changed: COMTRACE_ANALYSIS_STATUS.")
        }
        $afterValues = $afterEnum.values
        foreach ($beforeValue in $beforeEnum.values.PSObject.Properties) {
            $afterValue = $afterValues.PSObject.Properties[$beforeValue.Name]
            if ($null -eq $afterValue) {
                [void]$errors.Add("Public enum value was removed: $($beforeValue.Name).")
            }
            elseif ([string]$beforeValue.Value -ne [string]$afterValue.Value) {
                [void]$errors.Add("Public enum numeric value changed: $($beforeValue.Name).")
            }
        }
    }

    $beforeFunctions = @($Baseline.layout.public_functions | ForEach-Object { [string]$_ })
    $afterFunctions = @($Candidate.layout.public_functions | ForEach-Object { [string]$_ })
    foreach ($functionName in $beforeFunctions) {
        if ($functionName -notin $afterFunctions) {
            [void]$errors.Add("Public function was removed: $functionName.")
            continue
        }
        $beforeDeclaration = $Baseline.public_function_declarations.PSObject.Properties[$functionName]
        $afterDeclaration = $Candidate.public_function_declarations.PSObject.Properties[$functionName]
        if ($null -eq $beforeDeclaration -or $null -eq $afterDeclaration) {
            [void]$errors.Add("Public function signature inventory is incomplete: $functionName.")
        }
        elseif ([string]$beforeDeclaration.Value -cne [string]$afterDeclaration.Value) {
            [void]$errors.Add("Public function declaration changed: $functionName.")
        }
    }

    foreach ($functionName in $afterFunctions) {
        if ($null -eq $Candidate.public_function_declarations.PSObject.Properties[$functionName]) {
            [void]$errors.Add("Candidate public function declaration is missing: $functionName.")
        }
    }

    $beforeHeaders = @($Baseline.public_headers)
    $afterHeaders = @($Candidate.public_headers)
    foreach ($beforeHeader in $beforeHeaders) {
        $afterHeader = $afterHeaders | Where-Object { $_.name -eq $beforeHeader.name } | Select-Object -First 1
        if ($null -eq $afterHeader) {
            [void]$errors.Add("Public header was removed: $($beforeHeader.name).")
        }
        elseif ([string]$beforeHeader.sha256 -cne [string]$afterHeader.sha256) {
            [void]$warnings.Add("Public header content changed: $($beforeHeader.name). Review the declaration inventory and ownership/error contract.")
        }
    }

    return [pscustomobject]@{
        Errors = @($errors)
        Warnings = @($warnings)
        AddedTypes = @($candidateTypes | Where-Object { $_ -notin $baselineTypes })
        AddedFunctions = @($afterFunctions | Where-Object { $_ -notin $beforeFunctions })
    }
}

function ConvertFrom-ManifestText {
    param([string]$Text)
    return ConvertFrom-Json -InputObject $Text -ErrorAction Stop
}

if ($SelfTest) {
    $baselineJson = @'
{
  "manifest_format": 1,
  "public_headers": [{"name":"api.h","sha256":"old"}],
  "public_function_declarations": {"comtrace_one":"void comtrace_one(void)"},
  "layout": {
    "manifest_format": 1,
    "target": {"architecture":"x64","pointer_size":8,"size_t_size":8,"long_size":4,"guid_size":16},
    "analysis_schema": {"id":"comtrace.analysis","version":1},
    "types": {
      "PUBLIC_SAMPLE": {
        "size":16,
        "alignment":8,
        "fields":[{"name":"first","offset":0,"size":8},{"name":"second","offset":8,"size":4}]
      }
    },
    "analysis_status": {
      "size":4,
      "alignment":4,
      "values":{"COMTRACE_ANALYSIS_SUCCESS":0,"COMTRACE_ANALYSIS_INVALID_ARGUMENT":1}
    },
    "public_functions":["comtrace_one"]
  }
}
'@
    $baseline = ConvertFrom-ManifestText $baselineJson

    $compatible = ConvertFrom-ManifestText $baselineJson
    $compatible.layout.public_functions = @("comtrace_one", "comtrace_two")
    $compatible.public_function_declarations | Add-Member -MemberType NoteProperty -Name "comtrace_two" -Value "void comtrace_two(void)"
    $compatible.layout.types | Add-Member -MemberType NoteProperty -Name "PUBLIC_ADDITIVE" -Value ([pscustomobject]@{
        size = 4
        alignment = 4
        fields = @()
    })
    $compatible.public_headers[0].sha256 = "new"
    $result = Compare-PublicApiAbi $baseline $compatible
    if ($result.Errors.Count -ne 0 -or $result.AddedFunctions.Count -ne 1 -or $result.AddedTypes.Count -ne 1) {
        throw "ABI comparator self-test rejected a compatible additive change."
    }

    $breakingCases = @()
    $badLayout = ConvertFrom-ManifestText $baselineJson
    $badLayout.layout.types.PUBLIC_SAMPLE.fields[1].offset = 12
    $breakingCases += ,$badLayout

    $badEnum = ConvertFrom-ManifestText $baselineJson
    $badEnum.layout.analysis_status.values.COMTRACE_ANALYSIS_INVALID_ARGUMENT = 9
    $breakingCases += ,$badEnum

    $badEnumLayout = ConvertFrom-ManifestText $baselineJson
    $badEnumLayout.layout.analysis_status.alignment = 8
    $breakingCases += ,$badEnumLayout

    $removedEnumValue = ConvertFrom-ManifestText $baselineJson
    $removedEnumValue.layout.analysis_status.values.PSObject.Properties.Remove("COMTRACE_ANALYSIS_INVALID_ARGUMENT")
    $breakingCases += ,$removedEnumValue

    $reorderedFields = ConvertFrom-ManifestText $baselineJson
    $reorderedFields.layout.types.PUBLIC_SAMPLE.fields = @(
        $reorderedFields.layout.types.PUBLIC_SAMPLE.fields[1],
        $reorderedFields.layout.types.PUBLIC_SAMPLE.fields[0]
    )
    $breakingCases += ,$reorderedFields

    $removedType = ConvertFrom-ManifestText $baselineJson
    $removedType.layout.types.PSObject.Properties.Remove("PUBLIC_SAMPLE")
    $breakingCases += ,$removedType

    $badSignature = ConvertFrom-ManifestText $baselineJson
    $badSignature.public_function_declarations.comtrace_one = "int comtrace_one(void)"
    $breakingCases += ,$badSignature

    $removedFunction = ConvertFrom-ManifestText $baselineJson
    $removedFunction.layout.public_functions = @()
    $removedFunction.public_function_declarations = [pscustomobject]@{}
    $breakingCases += ,$removedFunction

    $wrongArchitecture = ConvertFrom-ManifestText $baselineJson
    $wrongArchitecture.layout.target.architecture = "x86"
    $breakingCases += ,$wrongArchitecture

    $wrongSchema = ConvertFrom-ManifestText $baselineJson
    $wrongSchema.layout.analysis_schema.version = 2
    $breakingCases += ,$wrongSchema

    foreach ($case in $breakingCases) {
        $caseResult = Compare-PublicApiAbi $baseline $case
        if ($caseResult.Errors.Count -eq 0) {
            throw "ABI comparator self-test accepted a breaking change."
        }
    }

    Write-Host "Public API ABI comparator self-test passed (additive, type/field layout, enum layout/value, signature, removal, target, and schema cases)."
    return
}

if ([string]::IsNullOrWhiteSpace($BaselinePath) -or [string]::IsNullOrWhiteSpace($CandidatePath)) {
    throw "Specify -BaselinePath and -CandidatePath, or use -SelfTest."
}
$baselineFullPath = (Resolve-Path -LiteralPath $BaselinePath -ErrorAction Stop).Path
$candidateFullPath = (Resolve-Path -LiteralPath $CandidatePath -ErrorAction Stop).Path
$baselineManifest = Get-Content -LiteralPath $baselineFullPath -Raw | ConvertFrom-Json -ErrorAction Stop
$candidateManifest = Get-Content -LiteralPath $candidateFullPath -Raw | ConvertFrom-Json -ErrorAction Stop
$comparison = Compare-PublicApiAbi $baselineManifest $candidateManifest

foreach ($warning in $comparison.Warnings) {
    Write-Warning $warning
}
if ($comparison.Errors.Count -gt 0) {
    $comparison.Errors | ForEach-Object { Write-Host ("BREAKING: {0}" -f $_) }
    throw ("ABI comparison failed: {0} breaking difference(s)." -f $comparison.Errors.Count)
}
Write-Host ("ABI comparison passed. Added types: {0}; added functions: {1}." -f $comparison.AddedTypes.Count, $comparison.AddedFunctions.Count)
return
