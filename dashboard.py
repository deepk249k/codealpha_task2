
import customtkinter as ctk
from tkinter import ttk, messagebox, filedialog
from queue import Queue, Empty
import csv

from packet_capture import PacketCapture


class NetworkDashboard(ctk.CTk):

    def __init__(self):
        super().__init__()

        # Window settings
        self.title("Network Packet Sniffer & Analyzer")
        self.geometry("1250x750")

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        # Packet storage
        self.packet_queue = Queue()
        self.total_packets = 0

        # Protocol statistics
        self.protocol_counts = {
            "TCP": 0,
            "UDP": 0,
            "DNS": 0,
            "ICMP": 0,
            "ARP": 0,
            "OTHER": 0
        }

        # Initialize packet capture
        self.capture = PacketCapture(self.packet_queue.put)

        # Create GUI components
        self.create_widgets()

        # Handle window close safely
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        # Load available network interfaces
        self.refresh_interfaces()

        # Start checking for captured packets
        self.after(100, self.update_packets)

    def create_widgets(self):

        # Main heading
        heading = ctk.CTkLabel(
            self,
            text="NETWORK PACKET SNIFFER & ANALYZER",
            font=("Arial", 25, "bold")
        )
        heading.pack(pady=20)

        # Interface selection frame
        control_frame = ctk.CTkFrame(self)
        control_frame.pack(fill="x", padx=20, pady=10)

        self.interface_box = ctk.CTkComboBox(
            control_frame,
            values=["Select Interface"],
            width=350
        )
        self.interface_box.pack(side="left", padx=10, pady=15)

        # Refresh interfaces button
        refresh_button = ctk.CTkButton(
            control_frame,
            text="Refresh Interfaces",
            command=self.refresh_interfaces
        )
        refresh_button.pack(side="left", padx=10)

        # Start capture button
        self.start_button = ctk.CTkButton(
            control_frame,
            text="Start Capture",
            command=self.start_capture,
            fg_color="green"
        )
        self.start_button.pack(side="left", padx=10)

        # Stop capture button
        self.stop_button = ctk.CTkButton(
            control_frame,
            text="Stop Capture",
            command=self.stop_capture,
            fg_color="red",
            state="disabled"
        )
        self.stop_button.pack(side="left", padx=10)

        # Export CSV button
        export_button = ctk.CTkButton(
            control_frame,
            text="Export CSV",
            command=self.export_csv
        )
        export_button.pack(side="left", padx=10)

        # Clear table button
        clear_button = ctk.CTkButton(
            control_frame,
            text="Clear Table",
            command=self.clear_table
        )
        clear_button.pack(side="left", padx=10)

        # Statistics frame
        stats_frame = ctk.CTkFrame(self)
        stats_frame.pack(fill="x", padx=20, pady=10)

        self.total_label = ctk.CTkLabel(
            stats_frame,
            text="Total Packets: 0",
            font=("Arial", 16, "bold")
        )
        self.total_label.pack(side="left", padx=20, pady=15)

        self.tcp_label = ctk.CTkLabel(
            stats_frame,
            text="TCP: 0"
        )
        self.tcp_label.pack(side="left", padx=20)

        self.udp_label = ctk.CTkLabel(
            stats_frame,
            text="UDP: 0"
        )
        self.udp_label.pack(side="left", padx=20)

        self.dns_label = ctk.CTkLabel(
            stats_frame,
            text="DNS: 0"
        )
        self.dns_label.pack(side="left", padx=20)

        self.icmp_label = ctk.CTkLabel(
            stats_frame,
            text="ICMP: 0"
        )
        self.icmp_label.pack(side="left", padx=20)

        # Packet table frame
        table_frame = ctk.CTkFrame(self)
        table_frame.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=15
        )

        columns = (
            "Source",
            "Destination",
            "Protocol",
            "Source Port",
            "Destination Port",
            "Size",
            "Payload"
        )

        self.packet_table = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings"
        )

        # Configure table headings and columns
        for column in columns:
            self.packet_table.heading(column, text=column)

            self.packet_table.column(
                column,
                width=150,
                anchor="center"
            )

        self.packet_table.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

    # Refresh network interfaces
    def refresh_interfaces(self):

        try:
            interfaces = self.capture.get_interfaces()

            if interfaces:
                self.interface_box.configure(values=interfaces)
                self.interface_box.set(interfaces[0])

            else:
                self.interface_box.configure(
                    values=["No interfaces found"]
                )
                self.interface_box.set("No interfaces found")

        except Exception as error:
            messagebox.showerror("Error", str(error))

    # Start packet capture
    def start_capture(self):

        interface = self.interface_box.get()

        if not interface or interface == "No interfaces found":
            messagebox.showwarning(
                "Warning",
                "Please select a network interface."
            )
            return

        try:
            self.capture.start_capture(interface)

            self.start_button.configure(state="disabled")
            self.stop_button.configure(state="normal")

            messagebox.showinfo(
                "Capture Started",
                "Network packet capture started successfully!"
            )

        except Exception as error:
            messagebox.showerror(
                "Capture Error",
                str(error)
            )

    # Stop packet capture
    def stop_capture(self):

        try:
            filename = self.capture.stop_capture()

            self.start_button.configure(state="normal")
            self.stop_button.configure(state="disabled")

            messagebox.showinfo(
                "Capture Stopped",
                f"Capture saved to:\n{filename}"
            )

        except Exception as error:
            messagebox.showerror(
                "Error",
                str(error)
            )

    # Update packet table
    def update_packets(self):

        try:
            while True:

                packet = self.packet_queue.get_nowait()

                self.total_packets += 1

                protocol = packet["protocol"]

                if protocol in self.protocol_counts:
                    self.protocol_counts[protocol] += 1

                self.packet_table.insert(
                    "",
                    "end",
                    values=(
                        packet["source"],
                        packet["destination"],
                        protocol,
                        packet["source_port"],
                        packet["destination_port"],
                        packet["size"],
                        packet["payload"]
                    )
                )

                self.update_statistics()

        except Empty:
            pass

        self.after(100, self.update_packets)

    # Update statistics
    def update_statistics(self):

        self.total_label.configure(
            text=f"Total Packets: {self.total_packets}"
        )

        self.tcp_label.configure(
            text=f"TCP: {self.protocol_counts['TCP']}"
        )

        self.udp_label.configure(
            text=f"UDP: {self.protocol_counts['UDP']}"
        )

        self.dns_label.configure(
            text=f"DNS: {self.protocol_counts['DNS']}"
        )

        self.icmp_label.configure(
            text=f"ICMP: {self.protocol_counts['ICMP']}"
        )

    # Export packet information to CSV
    def export_csv(self):

        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv")]
        )

        if not filename:
            return

        columns = (
            "Source",
            "Destination",
            "Protocol",
            "Source Port",
            "Destination Port",
            "Size",
            "Payload"
        )

        try:
            with open(
                filename,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:

                writer = csv.writer(file)
                writer.writerow(columns)

                for item in self.packet_table.get_children():

                    writer.writerow(
                        self.packet_table.item(item)["values"]
                    )

            messagebox.showinfo(
                "Export Successful",
                "Packet data exported successfully!"
            )

        except Exception as error:
            messagebox.showerror(
                "Export Error",
                str(error)
            )

    # Clear packet table
    def clear_table(self):

        for item in self.packet_table.get_children():
            self.packet_table.delete(item)

        self.total_packets = 0

        for protocol in self.protocol_counts:
            self.protocol_counts[protocol] = 0

        self.update_statistics()

    # Close application safely
    def on_close(self):

        try:
            self.capture.stop_capture()

        except Exception:
            pass

        self.destroy()
