# vulngo demo: a site and its source code in one scan.
# Regenerate from the repository root (Windows, after .\build.ps1):
#   vhs docs/tapes/demo.tape
Output docs/assets/demo.gif

Set Shell "powershell"
Set FontSize 15
Set Width 1000
Set Height 780
Set Padding 20
Set TypingSpeed 35ms
Set Theme { "name": "Larch", "background": "#0B0D0C", "foreground": "#ECEAE6", "cursor": "#DE8B4B" }

# Start the intentionally vulnerable demo site and write the demo project.
Hide
# Colors on even if the recording shell inherits NO_COLOR.
Type 'Remove-Item Env:NO_COLOR -ErrorAction SilentlyContinue'
Enter
Type '$demo = Start-Process -FilePath ".\vulngo-demo-app.exe" -ArgumentList "-addr 127.0.0.1:8099" -WindowStyle Hidden -PassThru'
Enter
Type 'Remove-Item -Recurse -Force .\demo-shop -ErrorAction SilentlyContinue; go run ./examples/vulnerable-repo -out demo-shop *> $null; Clear-Host'
Enter
Sleep 8s
Show

Type '.\vulngo.exe http://127.0.0.1:8099 --repo .\demo-shop --min-severity critical'
Sleep 600ms
Enter
Wait+Screen@90s /authorized to test/
Sleep 2s

# Scroll back to the Launch Readiness Score.
ScrollUp 36
Sleep 5s

Hide
Type 'Stop-Process -Id $demo.Id -Force; Remove-Item -Recurse -Force .\demo-shop -ErrorAction SilentlyContinue'
Enter
Sleep 500ms
