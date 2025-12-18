import threading
import logging
from datetime import datetime
import hashlib
import math

from config import get_config

try:
    from scapy.all import sniff, IP, TCP, UDP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

logger = logging.getLogger(__name__)
config = get_config()

class PacketCapture:
    def __init__(self, interface=None, packet_filter=None):
        if not SCAPY_AVAILABLE:
            logger.warning("Scapy not installed. Run: pip install scapy")
            logger.warning("Falling back to simulation mode")
        
        self.interface = interface or config.PACKET_INTERFACE
        self.packet_filter = packet_filter or config.PACKET_FILTER
        self.is_running = False
        self.packet_count = 0
        self.callbacks = []
        self.capture_thread = None
    
    def register_callback(self, callback):
        self.callbacks.append(callback)
    
    def _process_packet(self, packet):
        try:
            if not IP in packet:
                return
            
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            
            protocol = None
            src_port = None
            dst_port = None
            packet_size = len(packet)
            
            if TCP in packet:
                protocol = 'TCP'
                tcp_layer = packet[TCP]
                src_port = tcp_layer.sport
                dst_port = tcp_layer.dport
            elif UDP in packet:
                protocol = 'UDP'
                udp_layer = packet[UDP]
                src_port = udp_layer.sport
                dst_port = udp_layer.dport
            else:
                protocol = 'OTHER'
            
            traffic_data = {
                'id': self._generate_id(src_ip, dst_ip, src_port, dst_port),
                'timestamp': datetime.now(),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'protocol': protocol,
                'packet_size': packet_size,
                'duration': 0.0,
                'flow_rate': packet_size,
                'entropy': self._calculate_entropy(packet),
                'byte_count': packet_size,
                'label': 0,
                'is_real': True
            }
            
            for callback in self.callbacks:
                try:
                    callback(traffic_data)
                except Exception as e:
                    logger.error(f"Callback error: {e}")
            
            self.packet_count += 1
            PACKET_COUNT_LOG_INTERVAL = 100  # Add at class level
            if self.packet_count % PACKET_COUNT_LOG_INTERVAL == 0:
            
                logger.info(f"Processed {self.packet_count} packets")
        
        except Exception as e:
            logger.error(f"Error processing packet: {e}")
    
    def _generate_id(self, src_ip, dst_ip, src_port, dst_port):
        data = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}".encode()
        return hashlib.md5(data).hexdigest()
    
    def _calculate_entropy(self, packet):
        packet_bytes = bytes(packet)
        byte_counts = {}
        
        for byte in packet_bytes:
            byte_counts[byte] = byte_counts.get(byte, 0) + 1
        
        entropy = 0
        for count in byte_counts.values():
            probability = count / len(packet_bytes)
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def start(self):
        if not SCAPY_AVAILABLE:
            logger.warning("Scapy not available. Packet capture disabled.")
            return False
        
        if self.is_running:
            logger.warning("Packet capture already running")
            return False
        
        self.is_running = True
        self.capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self.capture_thread.start()
        logger.info(f"Packet capture started on interface: {self.interface or 'default'}")
        return True
    
    def _capture_loop(self):
        try:
            kwargs = {
                'iface': self.interface,
                'prn': self._process_packet,
                'filter': self.packet_filter,
                'store': False,
                'quiet': True
            }
            
            if config.PACKET_COUNT > 0:
                kwargs['count'] = config.PACKET_COUNT
            
            sniff(**kwargs)
        except Exception as e:
            logger.error(f"Capture error: {e}")
            self.is_running = False
    
    def stop(self):
        self.is_running = False
        logger.info(f"Packet capture stopped. Total packets: {self.packet_count}")
    
    def get_stats(self):
        return {
            'is_running': self.is_running,
            'packet_count': self.packet_count,
            'interface': self.interface,
            'scapy_available': SCAPY_AVAILABLE
        }
