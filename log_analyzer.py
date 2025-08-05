import random
from datetime import datetime, timedelta

# Sample Azure logs (with added failed logins for testing)
logs = [
    {"time": "2024-05-01T12:00:00", "user": "admin@coretek.com", "ip": "192.168.1.1", "action": "Login", "status": "Success", "location": "Michigan"},
    {"time": "2024-05-01T12:05:00", "user": "attacker@example.com", "ip": "45.33.6.227", "action": "Login", "status": "Failed", "location": "Russia"},
    {"time": "2024-05-01T12:10:00", "user": "admin@coretek.com", "ip": "89.160.20.1", "action": "Login", "status": "Success", "location": "Germany"},
    {"time": "2024-05-01T12:15:00", "user": "attacker@example.com", "ip": "45.33.6.227", "action": "Login", "status": "Failed", "location": "Russia"},
    {"time": "2024-05-01T12:20:00", "user": "attacker@example.com", "ip": "45.33.6.227", "action": "Login", "status": "Failed", "location": "Russia"},
    {"time": "2024-05-01T12:25:00", "user": "hacker@test.com", "ip": "103.4.5.666", "action": "Login", "status": "Failed", "location": "China"},
    {"time": "2024-05-01T12:30:00", "user": "hacker@test.com", "ip": "103.4.5.666", "action": "Login", "status": "Failed", "location": "China"}
]

def detect_threats(logs):
    threats = []
    high_risk_countries = ["Russia", "China", "North Korea"]
    user_locations = {}
    ip_failures = {}

    for log in logs:
        # Rule 1: Failed logins from high-risk countries
        if log["status"] == "Failed" and log["location"] in high_risk_countries:
            threats.append(f"Suspicious login: {log['user']} failed from {log['ip']} ({log['location']})")

        # Track locations per user
        if log["user"] not in user_locations:
            user_locations[log["user"]] = []
        user_locations[log["user"]].append(log["location"])

        # Track failed logins per IP
        if log["status"] == "Failed":
            ip = log["ip"]
            ip_failures[ip] = ip_failures.get(ip, 0) + 1

    # Rule 2: Impossible travel
    for user, locations in user_locations.items():
        if len(set(locations)) > 1:
            threats.append(f"Impossible travel alert: User {user} logged in from {', '.join(set(locations))}")

    # Rule 3: Brute-force detection
    for ip, count in ip_failures.items():
        if count >= 3:
            threats.append(f"Brute-force attempt: {count} failed logins from {ip}")

    return threats

def generate_summary(threats):
    summary = {
        "High-Risk Logins": 0,
        "Impossible Travel": 0,
        "Brute-Force Attempts": 0,
        "Total Threats": len(threats)
    }

    for threat in threats:
        if "Suspicious login" in threat:
            summary["High-Risk Logins"] += 1
        elif "Impossible travel" in threat:
            summary["Impossible Travel"] += 1
        elif "Brute-force" in threat:
            summary["Brute-Force Attempts"] += 1

    print("\n=== Threat Summary ===")
    for key, value in summary.items():
        print(f"{key}: {value}")
    
    return summary

def save_to_csv(threats, summary):
    import os
    
    # Create 'reports' directory if it doesn't exist
    output_dir = "reports"
    os.makedirs(output_dir, exist_ok=True)
    csv_path = os.path.join(output_dir, 'threat_report.csv')

    try:
        with open(csv_path, 'w', newline='') as f:
            # Write header
            f.write("Time,User,IP,Threat Type,Details\n")
            
            # Write each threat
            for threat in threats:
                time = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
                
                if "Suspicious login" in threat:
                    parts = threat.split()
                    user = parts[2]
                    ip = parts[4]
                    details = " ".join(parts[5:]).strip("()")
                    f.write(f"{time},{user},{ip},High-Risk Login,{details}\n")
                    
                elif "Impossible travel" in threat:
                    parts = threat.split()
                    user = parts[3]
                    details = " ".join(parts[5:])
                    f.write(f"{time},{user},N/A,Impossible Travel,{details}\n")
                    
                elif "Brute-force" in threat:
                    parts = threat.split()
                    ip = parts[4]
                    details = " ".join(parts[2:])
                    f.write(f"{time},N/A,{ip},Brute-Force Attempt,{details}\n")
            
            # Write summary
            f.write("\nThreat Summary\n")
            for key, value in summary.items():
                f.write(f"{key},{value}\n")
                
        print(f"\nSuccess! Report saved to: {os.path.abspath(csv_path)}")
        
    except PermissionError:
        print(f"ERROR: Permission denied when saving to {csv_path}")
    except Exception as e:
        print(f"ERROR: Failed to save report - {str(e)}")