<#
  Creates the lab users, team, and private channel inside a running Mattermost container,
  using `mmctl --local` (no server login needed, thanks to EnableLocalMode).

  Test passwords come from environment variables, never the command line:
      $env:REVOBENCH_PW_ADMIN1 = "<throwaway-password-with-a-digit>"
      $env:REVOBENCH_PW_RAHUL  = "<throwaway-password-with-a-digit>"
      $env:REVOBENCH_PW_ANITA  = "<throwaway-password-with-a-digit>"

  Usage:
      ./setup.ps1 -Project mm17      # must match the `docker compose -p` you started with

  mmctl commands verified against mattermost/mmctl docs (user_create, channel_create,
  team_users_add, channel_users_add).
#>
param(
    [string]$Project = "mm17"
)
$ErrorActionPreference = "Stop"

function Get-Pw([string]$name) {
    $v = [Environment]::GetEnvironmentVariable($name)
    if ([string]::IsNullOrEmpty($v)) {
        throw "Environment variable $name is not set. Set a test-only password first, e.g. `$env:$name = '<throwaway-password-with-a-digit>'"
    }
    return $v
}

$adminPw = Get-Pw "REVOBENCH_PW_ADMIN1"
$rahulPw = Get-Pw "REVOBENCH_PW_RAHUL"
$anitaPw = Get-Pw "REVOBENCH_PW_ANITA"

# Find the running mattermost container for this compose project.
$cid = (& docker compose -p $Project ps -q mattermost | Out-String).Trim()
if ([string]::IsNullOrEmpty($cid)) {
    throw "No running 'mattermost' container for project '$Project'. Start it first (see README.md)."
}
Write-Host "Using container $cid (project $Project)"

# Small wrapper: run mmctl in local mode inside the container.
function Invoke-Mm {
    & docker exec $cid mmctl --local @args
    if ($LASTEXITCODE -ne 0) { throw "mmctl failed: mmctl --local $($args -join ' ')" }
}

Write-Host "Creating users (admin1 = system admin)..."
Invoke-Mm user create --email admin1@example.com --username admin1 --password $adminPw --system-admin --email-verified
Invoke-Mm user create --email rahul@example.com  --username rahul  --password $rahulPw  --email-verified
Invoke-Mm user create --email anita@example.com  --username anita  --password $anitaPw  --email-verified

Write-Host "Creating team 'lab'..."
Invoke-Mm team create --name lab --display-name "Lab"

Write-Host "Adding users to team 'lab'..."
Invoke-Mm team users add lab admin1 rahul anita

Write-Host "Creating PRIVATE channel 'project-x'..."
Invoke-Mm channel create --team lab --name project-x --display-name "Project X" --private

# admin1 is added too: a system admin must be a channel member to POST into a private channel,
# and repro.py posts the probe messages as admin1.
Write-Host "Adding admin1, rahul, anita to 'project-x'..."
Invoke-Mm channel users add lab:project-x admin1 rahul anita

Write-Host ""
Write-Host "Setup complete for project '$Project'."
Write-Host "Next: python repro.py --trigger global"
