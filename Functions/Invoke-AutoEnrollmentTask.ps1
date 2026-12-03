function Invoke-AutoEnrollmentTask {
    <#
    .SYNOPSIS
    Starts Certificate Autoenrollment for the current User or for the local Machine.

    .DESCRIPTION
    Runs the "UserTask" or, with -MachineContext, the "SystemTask" Scheduled Task of the Certificate Services Client
    (\Microsoft\Windows\CertificateServicesClient\), which performs Certificate Autoenrollment.

    .OUTPUTS
    System.Boolean. Returns True once the Task has been started, or with -Wait, once it has finished.

    .EXAMPLE
    Invoke-AutoEnrollmentTask

    Starts Autoenrollment for the current User.

    .EXAMPLE
    Invoke-AutoEnrollmentTask -MachineContext -Wait

    Starts Autoenrollment for the local Machine and waits until it has finished. Must be run with Elevation.
    #>
    [CmdletBinding()]
    [OutputType([System.Boolean])]
    param(
        # Starts Autoenrollment for the local Machine instead of the current User.
        # You must execute the Command with Elevation (Run as Administrator) then.
        [Alias("Machine")]
        [Parameter(Mandatory = $False)]
        [Switch]
        $MachineContext,

        # Waits until the Autoenrollment Task has finished.
        [Parameter(Mandatory = $false)]
        [switch]
        $Wait
    )

    begin {}

    process {

        # Ensuring we work with Elevation when messing with the Computer Certificate Store
        if ($MachineContext.IsPresent) {

            if (-not (Test-IsElevated)) {
                Write-Error -Message ("This must be run with Elevation (Run as Administrator) " +
                    "when using the Machine Context!")
                return
            }
        }

        if ($MachineContext.IsPresent) {
            $TaskName = "SystemTask"
            $Flags = $TaskRunFlags.TASK_RUN_NO_FLAGS
        } else {
            $TaskName = "UserTask"
            # The task is run as the user who is calling the Run method (instead of "INTERACTIVE")
            $Flags = $TaskRunFlags.TASK_RUN_AS_SELF
        }

        # Set before the try, so the finally block can release whatever was created before a failure
        $TaskScheduler = $null
        $Task = $null

        try {

            $TaskScheduler = New-Object -ComObject "Schedule.Service"
            $TaskScheduler.Connect()

            $Task = $TaskScheduler.GetFolder("Microsoft\Windows\CertificateServicesClient").GetTask($TaskName)

            [void]($Task.RunEx($null, $Flags, 0, $null))

            if ($Wait.IsPresent) {
                do {
                    Start-Sleep -Seconds 1
                } while ((Get-ScheduledTask -TaskPath \Microsoft\Windows\CertificateServicesClient\ -TaskName $TaskName
                    ).PSBase.CimInstanceProperties['State'].Value -eq
                    [Microsoft.PowerShell.Cmdletization.GeneratedTypes.ScheduledTask.StateEnum]::Running)
            }

            return $True

        } catch {
            Write-Error -Message $PSItem.Exception.Message
            return
        } finally {
            # Either may still be $null here when something failed early - Unregister-ComObject skips those
            $Task | Unregister-ComObject
            $TaskScheduler | Unregister-ComObject
        }
    }

    end {}

}
