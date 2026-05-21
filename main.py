import flet as ft
from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict
import time
import pandas as pd
from collections import deque
import numpy as np
import matplotlib.pyplot as plt
from matplotlib.backends.backend_agg import FigureCanvasAgg
from io import BytesIO
import base64

# ======================================================
# DOS Detection System
# ======================================================

PACKET_THRESHOLD = 100
SYN_THRESHOLD = 50
TIME_WINDOW = 5


def main(page: ft.Page):

    # ==================================================
    # Window Settings
    # ==================================================

    page.title = "DOS Detection System"
    page.window_width = 1450
    page.window_height = 850
    page.bgcolor = "#0d1117"
    page.theme_mode = ft.ThemeMode.DARK
    page.padding = 10

    # ==================================================
    # Variables
    # ==================================================

    packet_count = defaultdict(int)
    syn_count = defaultdict(int)
    
    packet_history = deque(maxlen=5000)

    start_time = time.time()

    # ==================================================
    # Header
    # ==================================================

    title = ft.Text(
        "DOS Detection System",
        size=36,
        weight=ft.FontWeight.BOLD,
        color="white"
    )

    status_text = ft.Text(
        "NORMAL",
        size=24,
        weight=ft.FontWeight.BOLD,
        color="green"
    )

    header = ft.Container(
        content=ft.Row(
            [
                title,
                ft.Container(expand=True),

                ft.Text(
                    "Status:",
                    size=24,
                    color="white"
                ),

                status_text
            ]
        ),
        bgcolor="#161b22",
        padding=20,
        border_radius=10,
        border=ft.border.all(2, "#30363d")
    )

    # ==================================================
    # Traffic Header Banner
    # ==================================================

    packet_header = ft.Container(
        content=ft.Row(
            [
                ft.Text(
                    "TIME",
                    color="black",
                    weight=ft.FontWeight.BOLD,
                    size=13,
                    width=80
                ),

                ft.Text(
                    "PROTOCOL",
                    color="black",
                    weight=ft.FontWeight.BOLD,
                    size=13,
                    width=130
                ),

                ft.Text(
                    "SOURCE IP",
                    color="black",
                    weight=ft.FontWeight.BOLD,
                    size=13,
                    width=140
                ),

                ft.Text(
                    "SOURCE PORT",
                    color="black",
                    weight=ft.FontWeight.BOLD,
                    size=13,
                    width=140
                ),

                ft.Text(
                    "DESTINATION IP",
                    color="black",
                    weight=ft.FontWeight.BOLD,
                    size=13,
                    width=175
                ),

                ft.Text(
                    "DEST PORT",
                    color="black",
                    weight=ft.FontWeight.BOLD,
                    size=13,
                    width=130
                ),

                ft.Text(
                    "FLAGS",
                    color="black",
                    weight=ft.FontWeight.BOLD,
                    size=13,
                    width=85
                ),

                ft.Text(
                    "LENGTH",
                    color="black",
                    weight=ft.FontWeight.BOLD,
                    size=13,
                    width=80
                )
            ]
        ),
        bgcolor="#58a6ff",
        padding=10,
        border_radius=8
    )

    # ==================================================
    # Traffic Log
    # ==================================================

    traffic_log = ft.ListView(
        expand=True,
        spacing=2,
        auto_scroll=False
    )

    traffic_container = ft.Container(
        content=ft.Column(
            [
                packet_header,
                ft.Divider(),
                traffic_log
            ],
            expand=True
        ),
        expand=True,
        bgcolor="#161b22",
        padding=10,
        border_radius=10,
        border=ft.border.all(2, "#30363d")
    )

    # ==================================================
    # Description / Alerts
    # ==================================================

    description_log = ft.ListView(
        expand=True,
        spacing=5,
        auto_scroll=True
    )

    description_container = ft.Container(
        content=ft.Column(
            [
                ft.Text(
                    "Status Description",
                    size=22,
                    weight=ft.FontWeight.BOLD,
                    color="white"
                ),

                ft.Divider(),

                description_log
            ],
            expand=True
        ),
        expand=True,
        bgcolor="#161b22",
        padding=15,
        border_radius=10,
        border=ft.border.all(2, "#30363d")
    )

    # ==================================================
    # Chart Placeholder
    # ==================================================

    # ==================================================
# Packet Rate Chart
# ==================================================

    chart_image = ft.Image(
        width=400,
        height=250,
        fit=ft.ImageFit.CONTAIN
    )

    chart_container = ft.Container(
        content=ft.Column(
            [
                ft.Text(
                    "Packet Rate Chart",
                    size=22,
                    weight=ft.FontWeight.BOLD,
                    color="white"
                ),

                ft.Divider(),

                chart_image
            ]
        ),
        height=350,
        bgcolor="#161b22",
        padding=15,
        border_radius=10,
        border=ft.border.all(2, "#30363d")
    )
    
    # ==================================================
    # Export Controls
    # ==================================================

    export_input = ft.TextField(
        label="Last Number of packets",
        width=175,
        value="1000",
        bgcolor="#21262d",
        color="white"
    )

    export_status = ft.Text(
        "",
        color="lightgreen"
    )


    def export_excel(e):

        try:

            num_packets = int(export_input.value)

            packets = list(packet_history)[-num_packets:]

            if len(packets) == 0:

                export_status.value = "No packets available"
                export_status.color = "orange"

            else:

                df = pd.DataFrame(packets)

                filename = (
                    f"packets_{int(time.time())}.xlsx"
                )

                df.to_excel(
                    filename,
                    index=False
                )

                export_status.value = (
                    f"Exported {len(packets)} packets"
                )

                export_status.color = "lightgreen"

                add_alert(
                    f"Packets exported to {filename}",
                    "cyan"
                )

            page.update()

        except Exception as ex:

            export_status.value = f"Export Error: {ex}"
            export_status.color = "red"

            page.update()


    export_button = ft.ElevatedButton(
        "EXPORT",
        width=100,
        on_click=export_excel
    )

    export_bar = ft.Container(

        content=ft.Row(
            [
                export_input,
                export_button,
                export_status
            ]
        ),

        padding=10,
        bgcolor="#161b22",
        border_radius=10,
        
        border=ft.border.all(2, "#30363d")
    )
    
    
    
    
    
    start_time = time.time()
    # Chart Data
    packet_rates = []
    time_points = []

    chart_start = time.time()
    # ==================================================
    # Right Panel
    # ==================================================

    right_panel = ft.Column(
        [
            chart_container,
            description_container,
            export_bar
        ],
        expand=1
    )

    # ==================================================
    # Main Layout
    # ==================================================

    body = ft.Row(
        [
            ft.Container(
                content=traffic_container,
                expand=3
            ),

            ft.VerticalDivider(width=2),

            ft.Container(
                content=right_panel,
                expand=1
            )
        ],
        expand=True
    )
    
    page.add(
        header,
        body,
    )

    # ==================================================
    # Add Alert
    # ==================================================

    def add_alert(message, color="red"):

        current_time = time.strftime("%H:%M:%S")

        description_log.controls.append(
            ft.Text(
                f"[{current_time}] {message}",
                color=color,
                size=14,
                weight=ft.FontWeight.BOLD
            )
        )

        if len(description_log.controls) > 200:
            description_log.controls.pop(0)

    # ==================================================
    # Add Packet Line
    # ==================================================

    def add_packet_line(
        timestamp,
        protocol,
        src,
        sport,
        dst,
        dport,
        flags,
        length,
        color
    ):
        
        traffic_log.controls.insert(0,

            ft.Container(

                content=ft.Row(

                    [
                        ft.Text(
                            timestamp,
                            width=110,
                            color=color,
                            size=12
                        ),

                        ft.Text(
                            protocol,
                            width=100,
                            color=color,
                            size=12
                        ),

                        ft.Text(
                            src,
                            width=180,
                            color=color,
                            size=12
                        ),

                        ft.Text(
                            str(sport),
                            width=120,
                            color=color,
                            size=12
                        ),

                        ft.Text(
                            dst,
                            width=180,
                            color=color,
                            size=12
                        ),

                        ft.Text(
                            str(dport),
                            width=120,
                            color=color,
                            size=12
                        ),

                        ft.Text(
                            str(flags),
                            width=100,
                            color=color,
                            size=12
                        ),

                        ft.Text(
                            str(length),
                            width=80,
                            color=color,
                            size=12
                        )
                    ]
                ),

                padding=5,
                border_radius=5,
                bgcolor="#21262d"
            )
        )
        packet_history.insert(0,{

            "Time": timestamp,
            "Protocol": protocol,
            "Source IP": src,
            "Source Port": sport,
            "Destination IP": dst,
            "Destination Port": dport,
            "Flags": flags,
            "Length": length
        })

        # Keep old packets scrollable
        if len(traffic_log.controls) > 2000:
            traffic_log.controls.pop(0)
    # ==================================================
# Update Packet Rate Chart
# ==================================================

    def update_chart(rate):

        current_second = int(time.time() - chart_start)

        time_points.append(current_second)
        packet_rates.append(rate)

        # Keep last 30 points
        if len(packet_rates) > 30:
            packet_rates.pop(0)
            time_points.pop(0)

        # Convert to numpy arrays
        x = np.array(time_points)
        y = np.array(packet_rates)

        # Create plot
        fig, ax = plt.subplots(figsize=(4, 2.5))

        ax.plot(x, y, linewidth=2)

        ax.set_title("Packets Per Window")
        ax.set_xlabel("Time")
        ax.set_ylabel("Packets")

        fig.tight_layout()

        # Convert chart to image
        buffer = BytesIO()

        canvas = FigureCanvasAgg(fig)
        canvas.print_png(buffer)

        img_base64 = base64.b64encode(
            buffer.getvalue()
        ).decode("utf-8")

        chart_image.src_base64 = img_base64

        plt.close(fig)
    # ==================================================
    # Detect Packet
    # ==================================================

    def detect_packet(packet):

        nonlocal start_time

        try:

            if IP in packet:

                timestamp = time.strftime("%H:%M:%S")

                src = packet[IP].src
                dst = packet[IP].dst

                length = len(packet)

                packet_count[src] += 1

                # ======================================
                # TCP
                # ======================================

                if packet.haslayer(TCP):

                    sport = packet[TCP].sport
                    dport = packet[TCP].dport
                    flags = packet[TCP].flags

                    add_packet_line(
                        timestamp,
                        "TCP",
                        src,
                        sport,
                        dst,
                        dport,
                        flags,
                        length,
                        "cyan"
                    )

                    # SYN Detection
                    if flags == "S":

                        syn_count[src] += 1

                        add_alert(
                            f"SYN Packet detected from {src}",
                            "orange"
                        )

                        if syn_count[src] > SYN_THRESHOLD:

                            status_text.value = "ATTACK"
                            status_text.color = "red"

                            add_alert(
                                f"SYN FLOOD attack detected from {src}",
                                "red"
                            )

                # ======================================
                # UDP
                # ======================================

                elif packet.haslayer(UDP):

                    sport = packet[UDP].sport
                    dport = packet[UDP].dport

                    add_packet_line(
                        timestamp,
                        "UDP",
                        src,
                        sport,
                        dst,
                        dport,
                        "-",
                        length,
                        "yellow"
                    )

                # ======================================
                # ICMP
                # ======================================

                elif packet.haslayer(ICMP):

                    icmp_type = packet[ICMP].type

                    add_packet_line(
                        timestamp,
                        "ICMP",
                        src,
                        "-",
                        dst,
                        f"TYPE={icmp_type}",
                        "-",
                        length,
                        "lightgreen"
                    )

                # ======================================
                # DOS Detection
                # ======================================

                current_time = time.time()

                if current_time - start_time >= TIME_WINDOW:

                    attack_found = False

                    for ip, count in packet_count.items():

                        if count > PACKET_THRESHOLD:

                            attack_found = True

                            status_text.value = "ATTACK"
                            status_text.color = "red"

                            add_alert(
                                f"Possible DOS attack from {ip} | Packets={count}",
                                "red"
                            )

                    if not attack_found:

                        status_text.value = "NORMAL"
                        status_text.color = "green"
                    total_packets = sum(packet_count.values())

                    update_chart(total_packets)
                    packet_count.clear()
                    syn_count.clear()

                    start_time = current_time

                try:
                    page.update()
                except:
                    pass

        except Exception as e:

            add_alert(
                f"Error: {str(e)}",
                "yellow"
            )

    # ==================================================
    # Sniff Packets
    # ==================================================

    def sniff_packets():

        add_alert(
            "Starting packet capture...",
            "cyan"
        )

        try:

            sniff(
                prn=detect_packet,
                store=False
            )

        except Exception as e:

            add_alert(
                f"Sniffing Error: {e}",
                "red"
            )

    # ==================================================
    # Start Background Thread
    # ==================================================

    page.run_thread(sniff_packets)


# ======================================================
# Run App
# ======================================================

ft.app(target=main)