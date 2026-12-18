# The README demo: `vhs demo.tape` writes demo.gif (https://github.com/charmbracelet/vhs).
# Needs `expiryradar` on PATH and AWS credentials of the account to show in the environment.
Output demo.gif

Set Shell bash
Set FontSize 15
Set Width 1440
Set Height 660
Set Padding 20
Set TypingSpeed 60ms

Hide
Type "export PS1='$ ' && clear"
Enter
Show

Sleep 500ms
Type "expiryradar --regions us-east-1"
Sleep 600ms
Enter
Wait+Screen@90s /utm_source=cli/
Sleep 20s # time to read the report before the GIF loops
