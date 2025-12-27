"""
Live packet sniffer using Scapy.

Captures network packets in a background thread with optional filtering.
Provides a thread-safe interface to access captured packets.
"""

import threading
import queue
import time
from scapy.all import sniff, IP, TCP, UDP
from typing import List, Callable, Optional


class LivePacketSniffer:
    """
    Captures live network packets in a background thread.
    
    Thread-safe packet collection with optional filtering and callbacks.
    """
    
    def __init__(
        self,
        interface: Optional[str] = None,
        packet_filter: Optional[str] = None,
        max_packets_buffer: int = 10000,
        callback: Optional[Callable] = None
    ):
        """
        Initialize the packet sniffer.
        
        Args:
            interface: Network interface to sniff on (e.g., 'eth0', 'Wi-Fi').
                      If None, Scapy will select the default interface.
            packet_filter: BPF filter string (e.g., 'tcp port 80', 'udp').
                          If None, captures all packets.
            max_packets_buffer: Maximum packets to hold in memory before old packets are dropped.
            callback: Optional function to call for each captured packet.
                     Signature: callback(packet)
        """
        self.interface = interface
        self.packet_filter = packet_filter
        self.max_packets_buffer = max_packets_buffer
        self.callback = callback
        
        # Thread management
        self._thread = None
        self._running = False
        self._stop_event = threading.Event()
        
        # Packet storage (thread-safe queue)
        self._packet_queue = queue.Queue(maxsize=max_packets_buffer)
        
        # Statistics
        self._total_packets_captured = 0
        self._lock = threading.Lock()
    
    def start(self):
        """Start the packet sniffer in a background thread."""
        if self._running:
            print("[Sniffer] Already running")
            return
        
        self._running = True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()
        print(f"[Sniffer] Started on interface={self.interface}, filter={self.packet_filter}")
    
    def stop(self):
        """Stop the packet sniffer."""
        if not self._running:
            print("[Sniffer] Not running")
            return
        
        self._running = False
        self._stop_event.set()
        
        if self._thread:
            self._thread.join(timeout=5)
        
        print(f"[Sniffer] Stopped. Total packets captured: {self._total_packets_captured}")
    
    def _sniff_loop(self):
        """Internal loop that runs in the background thread."""
        try:
            sniff(
                iface=self.interface,
                filter=self.packet_filter,
                prn=self._packet_handler,
                stop_filter=lambda x: self._stop_event.is_set(),
                store=False  # Don't store packets in memory (we manage our own queue)
            )
        except Exception as e:
            print(f"[Sniffer] Error during packet capture: {e}")
            self._running = False
    
    def _packet_handler(self, packet):
        """Callback for each captured packet."""
        # Skip non-IP packets
        if IP not in packet:
            return
        
        # Update statistics
        with self._lock:
            self._total_packets_captured += 1
        
        # Custom callback
        if self.callback:
            try:
                self.callback(packet)
            except Exception as e:
                print(f"[Sniffer] Error in callback: {e}")
        
        # Add to queue (drop oldest packet if buffer is full)
        try:
            self._packet_queue.put_nowait(packet)
        except queue.Full:
            try:
                self._packet_queue.get_nowait()  # Remove oldest
                self._packet_queue.put_nowait(packet)  # Add new
            except queue.Empty:
                pass
    
    def get_packets(self, max_count: Optional[int] = None) -> List:
        """
        Get captured packets from the buffer.
        
        Args:
            max_count: Maximum number of packets to return.
                      If None, returns all available packets.
        
        Returns:
            List of Scapy packet objects
        """
        packets = []
        count = 0
        max_count = max_count or self.max_packets_buffer
        
        try:
            while count < max_count:
                packet = self._packet_queue.get_nowait()
                packets.append(packet)
                count += 1
        except queue.Empty:
            pass
        
        return packets
    
    def peek_packets(self, max_count: Optional[int] = None) -> List:
        """
        Peek at captured packets without removing them from buffer.
        
        Args:
            max_count: Maximum number of packets to return.
        
        Returns:
            List of Scapy packet objects
        """
        packets = []
        count = 0
        max_count = max_count or self.max_packets_buffer
        
        # Note: This is a workaround since Queue doesn't support peeking
        # We get all packets, extract what we need, and put them back
        temp_packets = []
        try:
            while count < max_count:
                packet = self._packet_queue.get_nowait()
                packets.append(packet)
                temp_packets.append(packet)
                count += 1
        except queue.Empty:
            pass
        
        # Put packets back (in reverse order to maintain FIFO)
        for packet in reversed(temp_packets):
            try:
                self._packet_queue.put_nowait(packet)
            except queue.Full:
                pass
        
        return packets
    
    def clear_packets(self):
        """Clear the packet buffer."""
        try:
            while True:
                self._packet_queue.get_nowait()
        except queue.Empty:
            pass
    
    def get_stats(self) -> dict:
        """Get sniffer statistics."""
        with self._lock:
            return {
                'running': self._running,
                'total_packets_captured': self._total_packets_captured,
                'buffered_packets': self._packet_queue.qsize()
            }
    
    def is_running(self) -> bool:
        """Check if the sniffer is running."""
        return self._running


def create_sniffer(
    interface: Optional[str] = None,
    packet_filter: Optional[str] = None
) -> LivePacketSniffer:
    """
    Factory function to create and start a live packet sniffer.
    
    Args:
        interface: Network interface to sniff on
        packet_filter: Optional BPF filter string
    
    Returns:
        Running LivePacketSniffer instance
    """
    sniffer = LivePacketSniffer(interface=interface, packet_filter=packet_filter)
    sniffer.start()
    return sniffer
