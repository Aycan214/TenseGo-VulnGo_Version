# vulngo demo: a site and its source code in one scan.
# Regenerate from the repository root (Windows, after .\build.ps1):
#   vhs docs/tapes/demo.tape
Output docs/assets/demo.gif

Set Shell "powershell"
Set FontSize 15
Set Width 1300
Set Height 780
Set Padding 20
Set TypingSpeed 35ms
Set Theme { "name": "Larch", "background": "#0B0D0C", "foreground": "#ECEAE6", "cursor": "#DE8B4B" }

# Start the intentionally vulnerable demo site and write the demo project.
Hide
Type '$demo = Start-Process -FilePath ".\vulngo-demo-app.exe" -ArgumentList "-addr 127.0.0.1:8088" -WindowStyle Hidden -PassThru'
Enter
Type 'Remove-Item -Recurse -Force "$env:TEMP\demo-shop" -ErrorAction SilentlyContinue; go run ./examples/vulnerable-repo -out "$env:TEMP\demo-shop" *> $null; Clear-Host'
Enter
Sleep 8s
Show

Type '.\vulngo.exe http://127.0.0.1:8088 --repo $env:TEMP\demo-shop --min-severity high'
Sleep 600ms
Enter
Sleep 26s

Hide
Type 'Stop-Process -Id $demo.Id -Force; Remove-Item -Recurse -Force "$env:TEMP\demo-shop" -ErrorAction SilentlyContinue'
Enter
Sleep 500ms
