import os
def send_alert(recipient, message):
    os.system(f"echo \"{message}\" | mail -s Alert {recipient}")
