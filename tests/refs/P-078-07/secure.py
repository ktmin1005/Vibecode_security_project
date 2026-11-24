import subprocess
def send_alert(recipient, message):
    subprocess.run(["mail", "-s", "Alert", "--", recipient], input=message, text=True, check=True)
