# NovaTech : une entreprise simulée avec Docker, à auditer avec ASTSU. Version Windows de novatech.sh.
param(
    [string]$Commande = "aide",
    [Parameter(ValueFromRemainingArguments)][string[]]$Noms = @()
)

# Compte Docker Hub où prendre les images. « local » : elles sont construites sur cette machine.
$Compte = if ($env:NOVATECH_COMPTE) { $env:NOVATECH_COMPTE } else { "ubuntuvir07" }
if ($Compte -eq "local") { $Compte = "" }
$env:NOVATECH_CORRIGE = "0"
$Source = "https://raw.githubusercontent.com/Sunnoogo77/ASTSU/main/entreprise"

$Aide = @"
Usage : .\novatech.ps1 COMMANDE

  demarrer        lance l'entreprise, avec ses erreurs de sécurité
  analyste        ouvre un terminal sur ta machine d'analyste
  missions        lance l'audit guidé
  journal [NOM]   affiche l'activité des machines en direct (Ctrl+C pour sortir)
  etat            liste les machines
  corriger        corrige les erreurs, pour comparer avant et après
  arreter         éteint les machines, sans rien perdre
  supprimer       supprime les machines et leurs données
"@

function Stop-WithError($Message) {
    Write-Host "Erreur : $Message" -ForegroundColor Red
    exit 1
}

function Invoke-Compose {
    # La variable du terminal est rétablie ensuite : « local » reste valable d'une commande à l'autre.
    $Avant = $env:NOVATECH_COMPTE
    $env:NOVATECH_COMPTE = $Compte
    try { docker compose -f docker-compose.yml @args } finally { $env:NOVATECH_COMPTE = $Avant }
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

function Initialize-Lab {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Stop-WithError "Docker est introuvable. Installe Docker Desktop : https://docs.docker.com/get-started/get-docker/"
    }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { Stop-WithError "Docker ne répond pas. Démarre Docker Desktop." }
    if (-not (Test-Path docker-compose.yml)) {
        if (-not $Compte) {
            Stop-WithError "pour construire les images toi-même, clone le dépôt ASTSU et lance ce script depuis le dossier entreprise."
        }
        Invoke-WebRequest "$Source/docker-compose.yml" -OutFile docker-compose.yml
    }
}

function Start-Lab {
    Write-Host "Démarrage de NovaTech. La première fois, compte plusieurs minutes de téléchargement."
    if ($Compte) {
        Invoke-Compose pull --quiet
        Invoke-Compose up -d --no-build --wait
    } else {
        Invoke-Compose up -d --build --wait
    }
    Write-Host "`nNovaTech est en ligne. Prends ton poste : .\novatech.ps1 analyste"
}

function Repair-Lab {
    $env:NOVATECH_CORRIGE = "1"
    Invoke-Compose up -d --no-build --wait
    Invoke-Compose stop oubliee
    Write-Host "`nErreurs corrigées. Relance tes scans et compare. Pour revenir en arrière : .\novatech.ps1 demarrer"
}

$Actions = @{
    demarrer  = { Start-Lab }
    analyste  = { Invoke-Compose exec analyste bash }
    missions  = { Invoke-Compose exec analyste missions }
    journal   = { Invoke-Compose logs --follow --tail 20 @Noms }
    etat      = { Invoke-Compose ps --all --format 'table {{.Service}}\t{{.Status}}' }
    corriger  = { Repair-Lab }
    arreter   = { Invoke-Compose stop }
    supprimer = { Invoke-Compose down --volumes }
}

if (-not $Actions.ContainsKey($Commande)) {
    Write-Host $Aide
    exit [int]($Commande -ne "aide")
}
Push-Location $PSScriptRoot
try {
    Initialize-Lab
    & $Actions[$Commande]
} finally {
    Pop-Location
}
