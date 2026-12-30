
import os
from datetime import datetime
from threading import Lock

from scapy.all import (
    AsyncSniffer,
    get_if_list,
    get_if_addr,
    PcapWriter
)

from packet_analyzer import analyze_packet


class PacketCapture:

    def __init__(self, packet_callback):
        self.packet_callback = packet_callback
        self.sniffer = None
        self.writer = None
        self.lock = Lock()
        self.capture_file = None

        # Store display names and actual interface identifiers
        self.interface_map = {}

    # Get available network interfaces
    def get_interfaces(self):

        interfaces = get_if_list()
        interface_details = []

        self.interface_map.clear()

        for index, interface in enumerate(interfaces, start=1):

            try:
                ip_address = get_if_addr(interface)

                if interface == r"\Device\NPF_Loopback":
                    name = "Npcap Loopback Adapter"
                else:
                    name = f"Network Interface {index}"

                display_name = f"{name} | IP: {ip_address}"

                interface_details.append(display_name)

                # Map readable name to actual interface
                self.interface_map[display_name] = interface

            except Exception:
                interface_details.append(interface)
                self.interface_map[interface] = interface

        return interface_details

    # Start capturing packets
    def start_capture(self, interface):

        if self.sniffer is not None:
            if self.sniffer.running:
                return

        actual_interface = self.interface_map.get(interface)

        if actual_interface is None:
            raise ValueError(
                "Invalid network interface. Please refresh interfaces."
            )

        os.makedirs("captures", exist_ok=True)

        filename = datetime.now().strftime(
            "captures/capture_%Y%m%d_%H%M%S.pcap"
        )

        self.capture_file = filename

        self.writer = PcapWriter(
            filename,
            append=False,
            sync=True
        )

        self.sniffer = AsyncSniffer(
            iface=actual_interface,
            prn=self.process_packet,
            store=False
        )

        try:
            self.sniffer.start()

        except Exception:
            self.writer.close()
            self.writer = None
            self.sniffer = None
            raise

    # Process captured packets
    def process_packet(self, packet):

        with self.lock:
            if self.writer is not None:
                self.writer.write(packet)

        details = analyze_packet(packet)

        self.packet_callback(details)

    # Stop packet capture
    def stop_capture(self):

        if self.sniffer is not None:

            if self.sniffer.running:
                self.sniffer.stop()

            self.sniffer = None

        with self.lock:
            if self.writer is not None:
                self.writer.close()
                self.writer = None

        return self.capture_file
