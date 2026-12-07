#####################################################
# HelloID-Conn-Prov-Target-Zenya-Disable
# Update account
# PowerShell V2
#####################################################
# Enable TLS1.2
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12

#region functions
function Resolve-ZenyaError {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]
        $ErrorObject
    )
    process {
        $httpErrorObj = [PSCustomObject]@{
            ScriptLineNumber = $ErrorObject.InvocationInfo.ScriptLineNumber
            Line             = $ErrorObject.InvocationInfo.Line
            ErrorDetails     = $ErrorObject.Exception.Message
            FriendlyMessage  = $ErrorObject.Exception.Message
        }
        if (-not [string]::IsNullOrEmpty($ErrorObject.ErrorDetails.Message)) {
            $httpErrorObj.ErrorDetails = $ErrorObject.ErrorDetails.Message
        }
        elseif ($ErrorObject.Exception.GetType().FullName -eq 'System.Net.WebException') {
            if ($null -ne $ErrorObject.Exception.Response) {
                $streamReaderResponse = [System.IO.StreamReader]::new($ErrorObject.Exception.Response.GetResponseStream()).ReadToEnd()
                if (-not [string]::IsNullOrEmpty($streamReaderResponse)) {
                    $httpErrorObj.ErrorDetails = $streamReaderResponse
                }
            }
        }
        try {
            $errorObjectConverted = $httpErrorObj.ErrorDetails | ConvertFrom-Json -ErrorAction Stop

            if ($null -ne $errorObjectConverted.detail) {
                $errorObjectDetail = [regex]::Matches($errorObjectConverted.detail, '{(.*)}').Value
                if ($null -ne $errorObjectDetail) {
                    try {
                        $errorDetailConverted = $errorObjectDetail | ConvertFrom-Json -ErrorAction Stop
                        if ($null -ne $errorDetailConverted) {
                            if ($null -ne $errorDetailConverted.Error.Message) {
                                $httpErrorObj.FriendlyMessage = $errorDetailConverted.Error.Message
                            }
                            if ($null -ne $errorDetailConverted.title) {
                                $httpErrorObj.FriendlyMessage = $errorDetailConverted.title
                            }
                        }
                    }
                    catch {
                        $httpErrorObj.FriendlyMessage = $errorObjectDetail
                    }
                }
                else {
                    $httpErrorObj.FriendlyMessage = $errorObjectConverted.detail
                }

                if ($null -ne $errorObjectConverted.status) {
                    $httpErrorObj.FriendlyMessage = $httpErrorObj.FriendlyMessage + " (" + $errorObjectConverted.status + ")"
                }
            }
            elseif ($null -ne $errorObjectConverted.title) {
                $httpErrorObj.FriendlyMessage = $errorObjectConverted.title
                if ($null -ne $errorObjectConverted.errors) {
                    $httpErrorObj.FriendlyMessage = "$($httpErrorObj.FriendlyMessage) $($errorObjectConverted.errors | ConvertTo-Json -Compress)"
                }
                if ($null -ne $errorObjectConverted.status) {
                    $httpErrorObj.FriendlyMessage = $httpErrorObj.FriendlyMessage + " (" + $errorObjectConverted.status + ")"
                }
            }
            elseif ($null -ne $errorObjectConverted.message) {
                $httpErrorObj.FriendlyMessage = $errorObjectConverted.message
            }
            else {
                $httpErrorObj.FriendlyMessage = "$($httpErrorObj.ErrorDetails)"
            }
        }
        catch {
            $httpErrorObj.FriendlyMessage = "$($httpErrorObj.ErrorDetails)"
        }
        Write-Output $httpErrorObj
    }
}

function Convert-StringToBoolean($obj) {
    if ($obj -is [PSCustomObject]) {
        foreach ($property in $obj.PSObject.Properties) {
            $value = $property.Value
            if ($value -is [string]) {
                $lowercaseValue = $value.ToLower()
                if ($lowercaseValue -eq "true") {
                    $obj.$($property.Name) = $true
                }
                elseif ($lowercaseValue -eq "false") {
                    $obj.$($property.Name) = $false
                }
            }
            elseif ($value -is [PSCustomObject] -or $value -is [System.Collections.IDictionary]) {
                $obj.$($property.Name) = Convert-StringToBoolean $value
            }
            elseif ($value -is [System.Collections.IList]) {
                for ($i = 0; $i -lt $value.Count; $i++) {
                    $value[$i] = Convert-StringToBoolean $value[$i]
                }
                $obj.$($property.Name) = $value
            }
        }
    }
    return $obj
}
#endregion functions

#region account
# Define correlation
$correlationField = "Id"
$correlationValue = $actionContext.References.Account.Id

if ($actionContext.Origin -eq 'reconciliation') {
    $data = [pscustomobject]@{ 
        active = $false
    }
    $actionContext | Add-Member -MemberType NoteProperty -Name 'data' -Value $data -Force
}

$account = [PSCustomObject]$actionContext.Data

# Convert the properties containing "TRUE" or "FALSE" to boolean
$account = Convert-StringToBoolean $account

# If option to set department isn't toggled, remove from account object
if ($false -eq $actionContext.Configuration.setDepartment) {
    $account.PSObject.Properties.Remove("Department")
}

# If option to set manager isn't toggled, remove from account object
if ($false -eq $actionContext.Configuration.setManager) {
    $account.PSObject.Properties.Remove("Manager")
}
else {
    $account | Add-Member -MemberType NoteProperty -Name Manager -Value $actionContext.References.ManagerAccount.Id -Force
}

# Define properties to compare for update
$accountPropertiesToCompare = $account.PsObject.Properties.Name
#endRegion account

try {
    #region Verify account reference
    $actionMessage = "verifying account reference"
    
    if ([string]::IsNullOrEmpty($($actionContext.References.Account))) {
        throw "The account reference could not be found"
    }
    #endregion Verify account reference

    #region Create access token
    $actionMessage = "creating access token"

    $createAccessTokenBody = @{
        grant_type                = "client_credentials"
        client_id                 = $actionContext.Configuration.ScimClientId
        client_secret             = $actionContext.Configuration.ScimClientSecret
        token_expiration_disabled = $false
    }

    $createAccessTokenSplatParams = @{
        Uri             = "$($actionContext.Configuration.ScimBaseUrl)/oauth/token"
        Headers         = $headers
        Method          = "POST"
        ContentType     = "application/json"
        UseBasicParsing = $true
        Body            = ($createAccessTokenBody | ConvertTo-Json)
        Verbose         = $false
        ErrorAction     = "Stop"
    }

    $createAccessTokenResonse = Invoke-RestMethod @createAccessTokenSplatParams

    Write-Information "Created access token. Expires in: $($createAccessTokenResonse.expires_in | ConvertTo-Json)"
    #endregion Create access token

    #region Create headers
    $actionMessage = "creating headers"

    $headers = @{
        "Accept"       = "application/json"
        "Content-Type" = "application/json;charset=utf-8"
    }

    Write-Information "Created headers. Result (without Authorization): $($headers | ConvertTo-Json)."

    # Add Authorization after printing splat
    $headers['Authorization'] = "$($createAccessTokenResonse.token_type) $($createAccessTokenResonse.access_token)"
    #endregion Create headers

    #region Get account
    # API docs: https://identitymanagement.services.iprova.nl/swagger-ui/#!/scim/GetUserRequest
    $actionMessage = "querying Zenya account where [$($correlationField)] = [$($correlationValue)]"

    $getZenyaAccountSplatParams = @{
        Uri             = "$($actionContext.Configuration.ScimBaseUrl)/scim/users/$($actionContext.References.Account.Id)"
        Headers         = $headers
        Method          = "GET"
        ContentType     = "application/json;charset=utf-8"
        UseBasicParsing = $true
        Verbose         = $false
        ErrorAction     = "Stop"
    }
    
    $getZenyaAccountResponse = Invoke-RestMethod @getZenyaAccountSplatParams
    $correlatedAccount = $getZenyaAccountResponse

    Write-Information "Queried Zenya account where [$($correlationField)] = [$($correlationValue)]. Result: $($correlatedAccount | ConvertTo-Json)"
    #endregion Get account

    #region Account
    #region Calulate action
    $actionMessage = "calculating action"
    if (($correlatedAccount | Measure-Object).count -eq 1) {
        $outputPreviousData = [PSCustomObject]@{}
        $outputPreviousDataObject = $correlatedAccount | Select-Object -First 1
        foreach ($prop in $outputPreviousDataObject.PSObject.Properties) {
            if ($prop.Name -eq 'emails') {
                $outputPreviousData | Add-Member -MemberType NoteProperty -Name 'emails' -Value @($prop.Value.value) -Force
            }
            elseif ($prop.Name -eq 'phoneNumbers') {
                $outputPreviousData | Add-Member -MemberType NoteProperty -Name 'phonenumbers' -Value @($prop.Value.value) -Force
            }
            elseif ($prop.Name -eq 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User') {
                $manager = $prop.Value.manager.value
                if ($manager) {
                    $outputPreviousData | Add-Member -MemberType NoteProperty -Name 'manager' -Value $manager -Force
                }
                $department = $prop.Value.department
                if ($department) {
                    $outputPreviousData | Add-Member -MemberType NoteProperty -Name 'department' -Value $department -Force
                }
            }
            else {
                $outputPreviousData | Add-Member -MemberType NoteProperty -Name $prop.Name -Value $prop.Value -Force
            }
        }
        $outputContext.PreviousData = $outputPreviousData
        
        $actionMessage = "comparing current account to mapped properties"

        # Create previous account object to compare current data with specified account data - Only keep properties that are mapped
        [PSCustomObject]$previousAccount = $correlatedAccount | Select-Object $account.PSObject.Properties.Name

        # Add email as custom object to account object
        if ($null -ne $correlatedAccount.Emails) {
            $emailsObject = [System.Collections.ArrayList]@()
            foreach ($email in $correlatedAccount.Emails) {
                if ($email.type -eq "work") {
                    [void]$emailsObject.Add("work:$($email.value)")
                }
            }
            $previousAccount | Add-Member -MemberType NoteProperty -Name emails -Value $emailsObject -Force
        }

        # Add phonenumber as custom object to account object
        if ($null -ne $correlatedAccount.PhoneNumbers) {
            $phoneNumbersObject = [System.Collections.ArrayList]@()
            foreach ($phoneNumber in $correlatedAccount.PhoneNumbers) {
                if ($phoneNumber.type -eq "work") {
                    [void]$phoneNumbersObject.Add("work:$($phoneNumber.value)")
                }
            }
            $previousAccount | Add-Member -MemberType NoteProperty -Name phonenumbers -Value $phoneNumbersObject -Force
        }

        # Add department from the extension to previous account object
        if ($true -eq $actionContext.Configuration.setDepartment) {
            $previousAccount | Add-Member -MemberType NoteProperty -Name "Department" -Value $correlatedAccount."urn:ietf:params:scim:schemas:extension:enterprise:2.0:User".Department -Force
        }

        # Add manager from the extension to previous account object
        if ($true -eq $actionContext.Configuration.setManager) {
            $previousAccount | Add-Member -MemberType NoteProperty -Name "Manager" -Value $correlatedAccount."urn:ietf:params:scim:schemas:extension:enterprise:2.0:User".Manager.Value -Force
        }

        # Create reference object from previous account
        $accountReferenceObject = [PSCustomObject]@{}
        foreach ($previousAccountProperty in ($previousAccount | Get-Member -MemberType NoteProperty)) {
            # Add property using -join to support array values
            $accountReferenceObject | Add-Member -MemberType NoteProperty -Name $previousAccountProperty.Name.ToLower() -Value ($previousAccount.$($previousAccountProperty.Name) -join ",") -Force
        }

        # Create difference object from mapped properties
        $accountDifferenceObject = [PSCustomObject]@{}
        foreach ($accountProperty in $account.PSObject.Properties) {
            # Add property using -join to support array values
            $accountDifferenceObject | Add-Member -MemberType NoteProperty -Name $accountProperty.Name.ToLower() -Value ($accountProperty.Value -join ",") -Force
        }

        $accountSplatCompareProperties = @{
            ReferenceObject  = $accountReferenceObject.PSObject.Properties | Where-Object { $_.Name -in $accountPropertiesToCompare }
            DifferenceObject = $accountDifferenceObject.PSObject.Properties | Where-Object { $_.Name -in $accountPropertiesToCompare }
        }

        if ($null -ne $accountSplatCompareProperties.ReferenceObject -and $null -ne $accountSplatCompareProperties.DifferenceObject) {
            $accountPropertiesChanged = Compare-Object @accountSplatCompareProperties -PassThru
            $accountOldProperties = $accountPropertiesChanged | Where-Object { $_.SideIndicator -eq "<=" }
            $accountNewProperties = $accountPropertiesChanged | Where-Object { $_.SideIndicator -eq "=>" }
        }

        if ($accountNewProperties) {
            $actionAccount = "Update"
        }
        else {
            $actionAccount = "NoChanges"
        }            

        Write-Information "Compared current account to mapped properties. Result: $actionAccount"
    }
    elseif (($correlatedAccount | Measure-Object).count -eq 0) {
        $actionAccount = "NotFound"
    }
    elseif (($correlatedAccount | Measure-Object).count -gt 1) {
        $actionAccount = "MultipleFound"
    }
    #endregion Calulate action

    #region Process
    switch ($actionAccount) {
        "Update" {
            #region Update account
            # API docs: https://identitymanagement.services.iprova.nl/swagger-ui/#!/scim/PatchUser

            $actionMessage = "updating account with AccountReference: $($actionContext.References.Account | ConvertTo-Json)"

            # Create custom account object for update and set with default properties and values
            $updateAccountBody = [PSCustomObject]@{
                id         = $correlatedAccount.id
                operations = @()
            }

            # Add the updated properties to the custom account object for update
            foreach ($accountNewProperty in $accountNewProperties) {
                # Add department as extension property to account body
                if ($accountNewProperty.Name -eq "Department") {
                    $updateAccountBody.operations += @{ 
                        op    = "replace"
                        path  = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:Department"
                        value = $accountNewProperty.Value
                    }
                }
                # Add manager as extension property to account body
                elseif ($accountNewProperty.Name -eq "Manager") {
                    $updateAccountBody.operations += @{ 
                        op    = "replace"
                        path  = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:Manager"
                        value = $accountNewProperty.Value
                    }
                }
                # Transform and add emails to account body
                elseif ($accountNewProperty.Name -eq "Emails") {
                    foreach ($email in $accountNewProperty.Value) {
                        if ($email.StartsWith("work:")) {
                            $updateAccountBody.operations += @{      
                                op    = "replace"
                                path  = "emails[type eq `"work`"].value"
                                value = $email -replace "work:", ""
                            }
                        }
                    }
                }
                # Transform and add phonenumbers to account body
                elseif ($accountNewProperty.Name -eq "PhoneNumbers") {
                    foreach ($phoneNumber in $accountNewProperty.Value) {
                        if ($phoneNumber.StartsWith("work:")) {
                            $updateAccountBody.operations += @{
                                op    = "replace"
                                path  = "phoneNumbers[type eq `"work`"].value"
                                value = $phoneNumber -replace "work:", ""
                            }
                        }
                    }
                }
                else {
                    $updateAccountBody.operations += @{
                        op    = "replace"
                        path  = $accountNewProperty.name
                        value = $accountNewProperty.value
                    }
                }
            }
   

            $updateAccountSplatParams = @{
                Uri         = "$($actionContext.Configuration.ScimBaseUrl)/scim/users/$($actionContext.References.Account.Id)"
                Method      = "PATCH"
                Body        = ([System.Text.Encoding]::UTF8.GetBytes(($updateAccountBody | ConvertTo-Json -Depth 10)))
                ContentType = 'application/json; charset=utf-8'
                Verbose     = $false
                ErrorAction = "Stop"
            }

            Write-Information "SplatParams: $($updateAccountSplatParams | ConvertTo-Json)"

            if (-Not($actionContext.DryRun -eq $true)) {
                # Add header after printing splat
                $updateAccountSplatParams['Headers'] = $headers

                $updateAccountResponse = Invoke-RestMethod @updateAccountSplatParams

                $outputData = [PSCustomObject]@{}
                $outputObject = $updateAccountResponse | Select-Object -First 1
                foreach ($prop in $outputObject.PSObject.Properties) {
                    if ($prop.Name -eq 'emails') {
                        $outputData | Add-Member -MemberType NoteProperty -Name 'emails' -Value @($prop.Value.value) -Force
                    }
                    elseif ($prop.Name -eq 'phoneNumbers') {
                        $outputData | Add-Member -MemberType NoteProperty -Name 'phonenumbers' -Value @($prop.Value.value) -Force
                    }
                    elseif ($prop.Name -eq 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User') {
                        $manager = $prop.Value.manager.value
                        if ($manager) {
                            $outputData | Add-Member -MemberType NoteProperty -Name 'manager' -Value $manager -Force
                        }
                        $department = $prop.Value.department
                        if ($department) {
                            $outputData | Add-Member -MemberType NoteProperty -Name 'department' -Value $department -Force
                        }
                    }
                    else {
                        $outputData | Add-Member -MemberType NoteProperty -Name $prop.Name -Value $prop.Value -Force
                    }
                }
                $outputContext.Data = $outputData

                $outputContext.AuditLogs.Add([PSCustomObject]@{
                        # Action  = "" # Optional
                        Message = "Disabled account with AccountReference: $($outputContext.AccountReference | ConvertTo-Json)."
                        IsError = $false
                    })
            }
            else {
                Write-Warning "DryRun: Would disable account with AccountReference: $($outputContext.AccountReference | ConvertTo-Json)."
            }
            #endregion Update account

            break
        }

        "NoChanges" {
            #region No changes
            $actionMessage = "skipping updating account"

            $outputContext.Data = $outputPreviousData

            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    # Action  = "" # Optional
                    Message = "Skipped updating account with AccountReference: $($actionContext.References.Account | ConvertTo-Json). Reason: No changes."
                    IsError = $false
                })
            #endregion No changes

            break
        }

        "NotFound" {
            #region No account found
            $actionMessage = "skipping updating account"
        
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    # Action  = "" # Optional
                    Message = "Skipped updating account with AccountReference: $($actionContext.References.Account | ConvertTo-Json). Reason: No account found where [$($correlationField)] = [$($correlationValue)]. Possibly indicating that it could be deleted, or not correlated."
                    IsError = $false
                })
            #endregion No account found

            break
        }

        "MultipleFound" {
            #region Multiple accounts found
            $actionMessage = "updating account"

            # Throw terminal error
            throw "Multiple accounts found where [$($correlationField)] = [$($correlationValue)]. Please correct this to ensure the correlation results in a single unique account."
            #endregion Multiple accounts found

            break
        }
    }
    #endregion Process
}
catch {
    $ex = $PSItem
    if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
        $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
        $errorObj = Resolve-ZenyaError -ErrorObject $ex
        $auditMessage = "Error $($actionMessage). Error: $($errorObj.FriendlyMessage)"
        $warningMessage = "Error at Line [$($errorObj.ScriptLineNumber)]: $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
    }
    else {
        $auditMessage = "Error $($actionMessage). Error: $($ex.Exception.Message)"
        $warningMessage = "Error at Line [$($ex.InvocationInfo.ScriptLineNumber)]: $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
    }

    if ($auditMessage -like "*User not found*") {
        $outputContext.AuditLogs.Add([PSCustomObject]@{
                # Action  = "" # Optional
                Message = "Skipped updating account with AccountReference: $($actionContext.References.Account | ConvertTo-Json). Reason: No account found where [$($correlationField)] = [$($correlationValue)]. Possibly indicating that it could be deleted, or not correlated."
                IsError = $false
            })
    }
    else {
        Write-Warning $warningMessage

        $outputContext.AuditLogs.Add([PSCustomObject]@{
                # Action  = "" # Optional
                Message = $auditMessage
                IsError = $true
            })
    }
}
finally {
    # Check if auditLogs contains errors, if no errors are found, set success to true
    if ($outputContext.AuditLogs.IsError -contains $true) {
        $outputContext.Success = $false
    }
    else {
        $outputContext.Success = $true
    }
}