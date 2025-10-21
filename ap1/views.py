from django.shortcuts import render, redirect
from django.http import HttpResponse
from datetime import datetime, timedelta
from collections import defaultdict, deque
import csv
import os


# ---- IDPS Simulation Structures ----
track = defaultdict(deque)
block_list = set()
pre_blocked = {'192.168.1.177', '192.168.1.156'}

THRESHOLD = 3  # login requests
WINDOW = timedelta(seconds=60)

# In-memory users (no DB)
users = {}

def get_client_ip(request):
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    print(f"Client IP: {ip}")
    return ip


# ---- Signup ----
def signup(request):
    if request.method == "POST":
        username = request.POST['username']
        password = request.POST['password']

        if username in users:
            return HttpResponse("Username already exists!")
        users[username] = password
        return redirect('login')

    return render(request, 'signup.html')


# ---- Login ----
def login(request):
    global track,block_list
    print("hellooooo")
    ip = get_client_ip(request)
    now = datetime.now()

    if ip in pre_blocked or ip in block_list:
        return HttpResponse(f"🚫 Access Denied. Your IP {ip} is blocked.")

    if request.method == "POST":
        username = request.POST['username']
        password = request.POST['password']

        dq = track[ip]
        print(f'dq:{dq}')
        while dq and dq[0] < now - WINDOW:
            dq.popleft()
        
        # Track all login requests, not just failed ones
        dq.append(now)
        print(f'{dq}')
        # Check if this IP has made too many requests
        if len(dq) > THRESHOLD:
            block_list.add(ip)
            print(f"⚠️ ALERT: Blocking {ip} after {THRESHOLD} login requests in {WINDOW}")
            return HttpResponse("Too many login requests! Your IP is now blocked.")

        if username in users and users[username] == password:
            return redirect('dashboard')
        else:
            return HttpResponse("Invalid credentials.")

    return render(request, 'login.html')


# ---- Dashboard ----
def dashboard(request):
    # Optional: simulate reading your dataset
    dataset_path = os.path.join(os.path.dirname(__file__), "dataset.csv")

    if os.path.exists(dataset_path):
        with open(dataset_path, "r") as fin:
            reader = csv.reader(fin)
            header = next(reader)
            if not header[0].lower().startswith("timestamp"):
                fin.seek(0)
                reader = csv.reader(fin)
 
            for record in reader:
                ts_str, src_ip, dest_ip, packet_size = record[0], record[1], record[2], record[6]
 
                if int(packet_size) > 2000:
                    block_list.add(src_ip)
                    print(f"Blocking {src_ip}: bulk data {packet_size}")
                    continue

                try:
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f")
                except ValueError:
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")

                if src_ip in pre_blocked or src_ip in block_list:
                    continue

                key = (src_ip, dest_ip)
                print(src_ip,dest_ip)
                dq = track[key]
                dq.append(ts)
                while dq and dq[0] < ts - timedelta(seconds=1):
                    dq.popleft()

                if len(dq) >= 10:
                    block_list.add(src_ip)
                    print(f"ALERT: Blocking {src_ip} (10 packets in 1 sec)")

    return render(request, 'dashboard.html', {'blocked_ips': block_list})
