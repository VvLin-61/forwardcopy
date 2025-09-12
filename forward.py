import sys
import socket
import struct
import threading
import queue
import time
import collections
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from PyQt5.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QLineEdit, QTextEdit, QComboBox, QGroupBox, QFrame)
from PyQt5.QtCore import pyqtSignal, QObject, QTimer, Qt
from PyQt5.QtGui import QFont, QPalette, QColor

def get_local_ips():
    """获取本地所有IP地址"""
    ips = []
    try:
        hostname = socket.gethostname()
        addrs = socket.getaddrinfo(hostname, None)
        for addr in addrs:
            ip = addr[4][0]
            if ':' not in ip and ip != '127.0.0.1':  # 排除IPv6和回环地址
                if ip not in ips:
                    ips.append(ip)
    except Exception as e:
        print(f"获取本地IP出错: {e}")
    return ips

class PacketBuffer:
    """高效的数据包缓冲区"""
    def __init__(self, max_size=20000):  # 默认最大缓冲区
        self.buffer = collections.deque(maxlen=max_size)
        self.lock = threading.Lock()
        self.not_empty = threading.Condition(self.lock)
        self.dropped = 0
        
    def put(self, item):
        """非阻塞放入"""
        with self.lock:
            if len(self.buffer) >= self.buffer.maxlen:
                self.dropped += 1
                return False
            self.buffer.append(item)
            self.not_empty.notify()
            return True
    
    def get(self, timeout=0.1):
        """阻塞获取"""
        with self.not_empty:
            while len(self.buffer) == 0:
                if not self.not_empty.wait(timeout):
                    return None
            return self.buffer.popleft()
    
    def get_batch(self, max_items=10, timeout=0.1):
        """批量获取"""
        items = []
        with self.not_empty:
            end_time = time.time() + timeout
            while len(items) < max_items:
                remaining = end_time - time.time()
                if remaining <= 0:
                    break
                    
                if len(self.buffer) == 0:
                    if not self.not_empty.wait(remaining):
                        break
                
                if len(self.buffer) > 0:
                    items.append(self.buffer.popleft())
        
        return items
    
    def clear(self):
        """清空缓冲区"""
        with self.lock:
            self.buffer.clear()
            self.dropped = 0

class FastPacketParser:
    """快速数据包解析器"""
    
    # 预编译struct格式
    IP_HEADER_FMT = struct.Struct('!BBHHHBBH4s4s')
    UDP_HEADER_FMT = struct.Struct('!HHHH')
    
    def __init__(self, target_ports):
        self.target_ports = set(target_ports)
        self.last_packet_time = {}  # 添加包去重机制
        
    def parse_packet(self, raw_packet):
        """快速解析数据包，只处理目标端口，添加去重机制"""
        try:
            # 快速检查最小长度
            if len(raw_packet) < 28:  # IP头(20) + UDP头(8)
                return None
                
            # 解析IP头
            ip_header = self.IP_HEADER_FMT.unpack_from(raw_packet, 0)
            
            # 检查协议（17 = UDP）
            if ip_header[6] != 17:
                return None
            
            # 计算IP头长度
            iph_length = (ip_header[0] & 0xF) * 4
            
            # 快速端口检查
            if len(raw_packet) < iph_length + 8:
                return None
                
            # 只获取目标端口（偏移2字节）
            dst_port = struct.unpack_from('!H', raw_packet, iph_length + 2)[0]
            
            # 如果不是目标端口，立即返回
            if dst_port not in self.target_ports:
                return None
            
            # 完整解析UDP头
            udp_header = self.UDP_HEADER_FMT.unpack_from(raw_packet, iph_length)
            src_port = udp_header[0]
            udp_length = udp_header[2]
            
            # 提取UDP数据
            udp_data_start = iph_length + 8
            udp_data_end = udp_data_start + udp_length - 8
            
            if udp_data_end > len(raw_packet):
                return None
                
            udp_data = raw_packet[udp_data_start:udp_data_end]
            
            # 简单的包去重机制 - 基于数据内容和时间戳
            current_time = time.time()
            packet_hash = hash(udp_data)
            packet_key = (src_port, dst_port, packet_hash)
            
            # 检查是否是重复包（100ms内相同的包认为是重复）
            if packet_key in self.last_packet_time:
                if current_time - self.last_packet_time[packet_key] < 0.1:
                    return None  # 丢弃重复包
            
            self.last_packet_time[packet_key] = current_time
            
            # 清理旧的时间戳记录（每1000个包清理一次）
            if len(self.last_packet_time) > 1000:
                old_keys = [k for k, v in self.last_packet_time.items() if current_time - v > 1.0]
                for k in old_keys[:500]:  # 清理一半
                    del self.last_packet_time[k]
            
            return {
                'src_port': src_port,
                'dst_port': dst_port,
                'data': udp_data,
                'length': len(udp_data),
                'timestamp': current_time
            }
            
        except Exception:
            return None

class UDPPacketDuplicator(QObject):
    log_signal = pyqtSignal(str)
    stats_signal = pyqtSignal(dict)
    
    def __init__(self, capture_ip, capture_ports, forward_ip, forward_ports, log_level=1):
        super().__init__()
        self.capture_ip = capture_ip
        self.capture_ports = set(capture_ports)
        self.forward_ip = forward_ip
        self.forward_ports = forward_ports
        self.log_level = log_level
        self.worker_threads = 4  # 默认最大工作线程
        self.buffer_size = 20000  # 默认最大缓冲区
        self.running = False
        self.executor = None
        
        # 数据包缓冲区
        self.packet_buffer = PacketBuffer(max_size=self.buffer_size)
        
        # 快速解析器
        self.parser = FastPacketParser(self.capture_ports)
        
        # 统计信息
        self.stats = {
            'packets_captured': 0,
            'packets_forwarded': 0,
            'bytes_processed': 0,
            'errors': 0,
            'dropped': 0,
            'duplicates_filtered': 0
        }
        self.stats_lock = threading.RLock()
        
        # 添加数据包活跃度检测
        self.last_capture_time = 0
        self.no_data_threshold = 2.0  # 2秒无数据认为停止
        
    def log(self, message, level=2):
        """日志函数"""
        if level > self.log_level:
            return
            
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        log_msg = f"[{timestamp}] {message}"
        
        try:
            self.log_signal.emit(log_msg)
        except:
            pass
    
    def batch_update_stats(self, captures=0, forwards=0, bytes_proc=0, errors=0, dropped=0, duplicates=0):
        """批量更新统计"""
        if any([captures, forwards, bytes_proc, errors, dropped, duplicates]):
            with self.stats_lock:
                self.stats['packets_captured'] += captures
                self.stats['packets_forwarded'] += forwards
                self.stats['bytes_processed'] += bytes_proc
                self.stats['errors'] += errors
                self.stats['dropped'] += dropped
                self.stats['duplicates_filtered'] += duplicates
    
    def create_optimized_socket(self):
        """创建优化的原始套接字"""
        try:
            if sys.platform == "win32":
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
                sock.bind((self.capture_ip, 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)  # 2MB
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            else:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
                
            sock.settimeout(0.1)
            return sock
            
        except PermissionError:
            self.log("错误：需要管理员权限！", 1)
            raise
        except Exception as e:
            self.log(f"创建套接字失败: {e}", 1)
            raise
    
    def create_forward_socket(self):
        """创建转发套接字"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)  # 1MB
        return sock
    
    def capture_thread(self):
        """捕获线程"""
        capture_sock = None
        try:
            capture_sock = self.create_optimized_socket()
            
            # 统计缓存
            local_stats = {'captured': 0, 'bytes': 0, 'dropped': 0, 'duplicates': 0}
            stat_update_interval = 100
            
            while self.running:
                try:
                    packets_read = 0
                    max_batch = 50
                    
                    while packets_read < max_batch and self.running:
                        try:
                            raw_packet, addr = capture_sock.recvfrom(65535)
                            
                            # 更新最后捕获时间
                            self.last_capture_time = time.time()
                            
                            # 快速解析
                            packet_info = self.parser.parse_packet(raw_packet)
                            
                            if packet_info:
                                # 放入缓冲区
                                if not self.packet_buffer.put(packet_info):
                                    local_stats['dropped'] += 1
                                else:
                                    local_stats['captured'] += 1
                                    local_stats['bytes'] += packet_info['length']
                            else:
                                local_stats['duplicates'] += 1
                            
                            packets_read += 1
                            
                        except socket.timeout:
                            break
                        except socket.error as e:
                            if self.running:
                                self.log(f"捕获错误: {e}", 2)
                                break
                    
                    # 定期更新统计
                    if local_stats['captured'] >= stat_update_interval:
                        self.batch_update_stats(
                            captures=local_stats['captured'],
                            bytes_proc=local_stats['bytes'],
                            dropped=local_stats['dropped'],
                            duplicates=local_stats['duplicates']
                        )
                        local_stats = {'captured': 0, 'bytes': 0, 'dropped': 0, 'duplicates': 0}
                        
                except Exception as e:
                    if self.running:
                        self.log(f"捕获线程异常: {e}", 1)
                        time.sleep(0.1)
            
            # 最终统计更新
            if local_stats['captured'] > 0:
                self.batch_update_stats(
                    captures=local_stats['captured'],
                    bytes_proc=local_stats['bytes'],
                    dropped=local_stats['dropped'],
                    duplicates=local_stats['duplicates']
                )
            
        except Exception as e:
            if self.running:
                self.log(f"捕获线程初始化失败: {e}", 1)
        finally:
            if capture_sock:
                try:
                    capture_sock.close()
                except:
                    pass
    
    def forward_worker(self, worker_id):
        """转发工作线程"""
        forward_sock = None
        try:
            forward_sock = self.create_forward_socket()
            
            # 本地统计
            local_stats = {'forwarded': 0, 'errors': 0}
            stat_update_interval = 50
            
            while self.running:
                try:
                    # 检查数据流是否停止
                    current_time = time.time()
                    if current_time - self.last_capture_time > self.no_data_threshold:
                        if len(self.packet_buffer.buffer) > 0:
                            self.packet_buffer.clear()
                            self.log(f"检测到数据流停止，清空缓冲区", 2)
                        time.sleep(0.5)
                        continue
                    
                    # 批量获取数据包
                    packets = self.packet_buffer.get_batch(max_items=10, timeout=0.2)
                    
                    if not packets:
                        continue
                    
                    for packet_info in packets:
                        # 检查包的时效性（丢弃过旧的包）
                        if current_time - packet_info['timestamp'] > 1.0:
                            continue
                        
                        success_count = 0
                        
                        # 转发到所有目标端口
                        for forward_port in self.forward_ports:
                            try:
                                forward_sock.sendto(
                                    packet_info['data'],
                                    (self.forward_ip, forward_port)
                                )
                                success_count += 1
                            except Exception as e:
                                local_stats['errors'] += 1
                        
                        if success_count > 0:
                            local_stats['forwarded'] += success_count
                    
                    # 定期更新统计
                    if local_stats['forwarded'] + local_stats['errors'] >= stat_update_interval:
                        self.batch_update_stats(
                            forwards=local_stats['forwarded'],
                            errors=local_stats['errors']
                        )
                        local_stats = {'forwarded': 0, 'errors': 0}
                        
                except Exception as e:
                    local_stats['errors'] += 1
                    if self.running:
                        self.log(f"工作线程{worker_id}异常: {e}", 2)
            
            # 最终统计更新
            if any(local_stats.values()):
                self.batch_update_stats(
                    forwards=local_stats['forwarded'],
                    errors=local_stats['errors']
                )
            
        except Exception as e:
            if self.running:
                self.log(f"转发线程{worker_id}初始化失败: {e}", 1)
        finally:
            if forward_sock:
                try:
                    forward_sock.close()
                except:
                    pass
    
    def stats_reporter(self):
        """统计报告线程"""
        last_stats = self.stats.copy()
        
        while self.running:
            time.sleep(1)
            
            if not self.running:
                break
                
            with self.stats_lock:
                current_stats = self.stats.copy()
            
            # 计算速率
            packets_per_sec = current_stats['packets_captured'] - last_stats['packets_captured']
            bytes_per_sec = current_stats['bytes_processed'] - last_stats['bytes_processed']
            forwards_per_sec = current_stats['packets_forwarded'] - last_stats['packets_forwarded']
            
            if packets_per_sec > 0 or self.log_level > 0:
                mbps = (bytes_per_sec * 8) / (1024 * 1024)
                
                # 检查数据流状态
                current_time = time.time()
                data_active = (current_time - self.last_capture_time) < self.no_data_threshold
                
                stats_info = {
                    'packets_per_sec': packets_per_sec,
                    'forwards_per_sec': forwards_per_sec,
                    'mbps': mbps,
                    'total_packets': current_stats['packets_captured'],
                    'total_forwarded': current_stats['packets_forwarded'],
                    'dropped': current_stats['dropped'] + self.packet_buffer.dropped,
                    'errors': current_stats['errors'],
                    'buffer_size': len(self.packet_buffer.buffer),
                    'duplicates_filtered': current_stats['duplicates_filtered'],
                    'data_active': data_active
                }
                
                try:
                    self.stats_signal.emit(stats_info)
                except:
                    pass
                
                if mbps > 0.01:
                    status = "活跃" if data_active else "停止"
                    self.log(
                        f"[{status}] 速率: {mbps:.2f} Mbps | "
                        f"捕获: {packets_per_sec} pps | "
                        f"转发: {forwards_per_sec} pps | "
                        f"缓冲: {stats_info['buffer_size']}",
                        1
                    )
            
            last_stats = current_stats
    
    def start(self):
        """启动数据包处理"""
        if self.running:
            return
            
        self.running = True
        self.last_capture_time = time.time()
        self.stats = {
            'packets_captured': 0,
            'packets_forwarded': 0,
            'bytes_processed': 0,
            'errors': 0,
            'dropped': 0,
            'duplicates_filtered': 0
        }
        
        self.log(f"启动UDP复制转发: {self.worker_threads}个工作线程", 1)
        self.log(f"捕获 {self.capture_ip} 端口 {list(self.capture_ports)}", 1)
        self.log(f"转发到 {self.forward_ip} 端口 {self.forward_ports}", 1)
        
        # 创建线程池
        self.executor = ThreadPoolExecutor(max_workers=self.worker_threads + 2)
        
        # 启动捕获线程
        self.executor.submit(self.capture_thread)
        
        # 启动转发工作线程
        for i in range(self.worker_threads):
            self.executor.submit(self.forward_worker, i)
        
        # 启动统计线程
        self.executor.submit(self.stats_reporter)
    
    def stop(self):
        """停止所有线程"""
        if not self.running:
            return
            
        self.running = False
        self.log("正在停止...", 1)
        
        # 清空缓冲区
        self.packet_buffer.clear()
        
        # 等待线程池关闭
        if self.executor:
            try:
                self.executor.shutdown(wait=True, timeout=5)
            except Exception as e:
                self.log(f"线程池关闭异常: {e}", 2)
            finally:
                self.executor = None
        
        self.log("已停止", 1)

class ModernGroupBox(QGroupBox):
    """现代化的GroupBox样式"""
    def __init__(self, title):
        super().__init__(title)
        self.setStyleSheet("""
            QGroupBox {
                font-weight: bold;
                font-size: 13px;
                color: #2c3e50;
                border: 2px solid #bdc3c7;
                border-radius: 8px;
                margin-top: 10px;
                padding-top: 15px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 10px 0 10px;
                background-color: #ecf0f1;
                border-radius: 4px;
            }
        """)

class MainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("UDP数据包复制转发器 v4.0 专业版")
        self.resize(1000, 650)
        self.duplicator = None
        self.init_ui()
        self.init_timer()
    
    def init_ui(self):
        """初始化UI界面"""
        main_layout = QVBoxLayout()
        main_layout.setSpacing(15)
        main_layout.setContentsMargins(20, 20, 20, 20)
        
        # 标题栏
        title_frame = QFrame()
        title_frame.setFixedHeight(60)
        title_frame.setStyleSheet("""
            QFrame {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #3498db, stop:1 #2980b9);
                border-radius: 10px;
            }
        """)
        title_layout = QHBoxLayout(title_frame)
        
        title_label = QLabel("UDP数据包复制转发器")
        title_label.setStyleSheet("""
            QLabel {
                color: white;
                font-size: 20px;
                font-weight: bold;
                background: transparent;
            }
        """)
        
        version_label = QLabel("v4.0 专业版")
        version_label.setStyleSheet("""
            QLabel {
                color: #ecf0f1;
                font-size: 12px;
                background: transparent;
            }
        """)
        
        title_layout.addWidget(title_label)
        title_layout.addStretch()
        title_layout.addWidget(version_label)
        main_layout.addWidget(title_frame)
        
        # 配置区域
        config_frame = QFrame()
        config_layout = QVBoxLayout(config_frame)
        
        # 日志级别设置 - 单独放在顶部
        log_group = ModernGroupBox("日志设置")
        log_layout = QHBoxLayout()
        
        log_layout.addWidget(QLabel("详细度:"))
        self.log_level_combo = QComboBox()
        self.log_level_combo.addItems(["静音模式", "统计模式", "详细模式"])
        self.log_level_combo.setCurrentIndex(1)
        self.log_level_combo.setStyleSheet("""
            QComboBox {
                padding: 8px 12px;
                border: 2px solid #bdc3c7;
                border-radius: 6px;
                font-size: 12px;
                min-width: 120px;
            }
            QComboBox:focus {
                border-color: #3498db;
            }
            QComboBox::drop-down {
                border: none;
                width: 20px;
            }
        """)
        log_layout.addWidget(self.log_level_combo)
        log_layout.addStretch()
        
        log_group.setLayout(log_layout)
        config_layout.addWidget(log_group)
        
        # 网络配置
        network_layout = QHBoxLayout()
        
        # 捕获设置
        capture_group = ModernGroupBox("数据捕获")
        capture_layout = QVBoxLayout()
        
        capture_ip_layout = QHBoxLayout()
        capture_ip_layout.addWidget(QLabel("本地IP:"))
        self.capture_ip_combo = QComboBox()
        self.capture_ip_combo.setEditable(True)
        ips = get_local_ips()
        if ips:
            self.capture_ip_combo.addItems(ips)
        capture_ip_layout.addWidget(self.capture_ip_combo)
        capture_layout.addLayout(capture_ip_layout)
        
        capture_ports_layout = QHBoxLayout()
        capture_ports_layout.addWidget(QLabel("监听端口:"))
        self.capture_ports_edit = QLineEdit("10011,10012,10014")
        capture_ports_layout.addWidget(self.capture_ports_edit)
        capture_layout.addLayout(capture_ports_layout)
        
        capture_group.setLayout(capture_layout)
        network_layout.addWidget(capture_group)
        
        # 转发设置
        forward_group = ModernGroupBox("数据转发")
        forward_layout = QVBoxLayout()
        
        forward_ip_layout = QHBoxLayout()
        forward_ip_layout.addWidget(QLabel("目标IP:"))
        self.forward_ip_edit = QLineEdit("192.168.11.151")
        forward_ip_layout.addWidget(self.forward_ip_edit)
        forward_layout.addLayout(forward_ip_layout)
        
        forward_ports_layout = QHBoxLayout()
        forward_ports_layout.addWidget(QLabel("目标端口:"))
        self.forward_ports_edit = QLineEdit("30000,30001,30002")
        forward_ports_layout.addWidget(self.forward_ports_edit)
        forward_layout.addLayout(forward_ports_layout)
        
        forward_group.setLayout(forward_layout)
        network_layout.addWidget(forward_group)
        
        config_layout.addLayout(network_layout)
        main_layout.addWidget(config_frame)
        
        # 控制按钮
        control_frame = QFrame()
        control_layout = QHBoxLayout(control_frame)
        control_layout.setContentsMargins(10, 10, 10, 10)
        control_layout.setSpacing(10)
        
        self.start_btn = QPushButton("🚀 启动服务")
        self.start_btn.setFixedHeight(45)
        self.start_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #27ae60, stop:1 #229954);
                color: white;
                font-size: 14px;
                font-weight: bold;
                border: none;
                border-radius: 8px;
                padding: 0 20px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #2ecc71, stop:1 #27ae60);
            }
            QPushButton:pressed {
                background: #229954;
            }
            QPushButton:disabled {
                background: #95a5a6;
            }
        """)
        
        self.stop_btn = QPushButton("⏹ 停止服务")
        self.stop_btn.setFixedHeight(45)
        self.stop_btn.setEnabled(False)
        self.stop_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #e74c3c, stop:1 #c0392b);
                color: white;
                font-size: 14px;
                font-weight: bold;
                border: none;
                border-radius: 8px;
                padding: 0 20px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #ec7063, stop:1 #e74c3c);
            }
            QPushButton:pressed {
                background: #c0392b;
            }
            QPushButton:disabled {
                background: #95a5a6;
            }
        """)
        
        self.clear_btn = QPushButton("🗑 清空日志")
        self.clear_btn.setFixedHeight(45)
        self.clear_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #f39c12, stop:1 #e67e22);
                color: white;
                font-size: 14px;
                font-weight: bold;
                border: none;
                border-radius: 8px;
                padding: 0 20px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #f5b041, stop:1 #f39c12);
            }
            QPushButton:pressed {
                background: #e67e22;
            }
            QPushButton:disabled {
                background: #95a5a6;
            }
        """)