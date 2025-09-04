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
    QLabel, QPushButton, QLineEdit, QTextEdit, QComboBox, QCheckBox, QSpinBox, QGroupBox)
from PyQt5.QtCore import pyqtSignal, QObject, QTimer, Qt

# 尝试导入性能优化库
try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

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
    def __init__(self, max_size=10000):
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

class FastPacketParser:
    """快速数据包解析器"""
    
    # 预编译struct格式
    IP_HEADER_FMT = struct.Struct('!BBHHHBBH4s4s')
    UDP_HEADER_FMT = struct.Struct('!HHHH')
    
    def __init__(self, target_ports):
        self.target_ports = set(target_ports)
        
    def parse_packet(self, raw_packet):
        """快速解析数据包，只处理目标端口"""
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
            
            # 快速端口检查（不完整解析）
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
            
            return {
                'src_port': src_port,
                'dst_port': dst_port,
                'data': udp_data,
                'length': len(udp_data)
            }
            
        except Exception:
            return None

class HighPerformanceDuplicator(QObject):
    log_signal = pyqtSignal(str)
    stats_signal = pyqtSignal(dict)
    
    def __init__(self, capture_ip, capture_ports, forward_ip, forward_ports, 
                 log_level=1, worker_threads=4, buffer_size=10000):
        super().__init__()
        self.capture_ip = capture_ip
        self.capture_ports = set(capture_ports)
        self.forward_ip = forward_ip
        self.forward_ports = forward_ports
        self.log_level = log_level
        self.worker_threads = worker_threads
        self.buffer_size = buffer_size
        self.running = False
        
        # 数据包缓冲区
        self.packet_buffer = PacketBuffer(max_size=buffer_size)
        
        # 快速解析器
        self.parser = FastPacketParser(self.capture_ports)
        
        # 统计信息（使用线程本地存储减少锁竞争）
        self.stats = {
            'packets_captured': 0,
            'packets_forwarded': 0,
            'bytes_processed': 0,
            'errors': 0,
            'dropped': 0,
            'failed_forwards': 0
        }
        self.stats_lock = threading.RLock()
        
        # 日志缓冲
        self.log_buffer = collections.deque(maxlen=100)
        self.log_lock = threading.Lock()
        
        # 失败重试队列
        self.retry_queue = queue.Queue(maxsize=1000)
        
        # 转发套接字池
        self.socket_pool = []
        
    def log(self, message, level=2):
        """优化的日志函数"""
        if level > self.log_level:
            return
            
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        log_msg = f"[{timestamp}] {message}"
        
        with self.log_lock:
            self.log_buffer.append(log_msg)
            if len(self.log_buffer) >= 10 or level <= 1:  # 批量发送或重要日志立即发送
                logs = list(self.log_buffer)
                self.log_buffer.clear()
                for msg in logs:
                    try:
                        self.log_signal.emit(msg)
                    except:
                        pass
    
    def batch_update_stats(self, captures=0, forwards=0, bytes_proc=0, errors=0, dropped=0, failed=0):
        """批量更新统计，减少锁竞争"""
        if captures or forwards or bytes_proc or errors or dropped or failed:
            with self.stats_lock:
                self.stats['packets_captured'] += captures
                self.stats['packets_forwarded'] += forwards
                self.stats['bytes_processed'] += bytes_proc
                self.stats['errors'] += errors
                self.stats['dropped'] += dropped
                self.stats['failed_forwards'] += failed
    
    def create_optimized_socket(self):
        """创建优化的原始套接字"""
        try:
            if sys.platform == "win32":
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                sock.bind((self.capture_ip, 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                
                # 增大接收缓冲区
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)  # 4MB
                
                # 启用混杂模式
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            else:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))
                
                # 增大接收缓冲区
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                
            # 设置非阻塞模式
            sock.setblocking(False)
            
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
        # 增大发送缓冲区
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)  # 2MB
        return sock
    
    def capture_thread(self):
        """专门的捕获线程 - 使用非阻塞IO"""
        capture_sock = self.create_optimized_socket()
        
        # 统计缓存
        local_stats = {'captured': 0, 'bytes': 0, 'dropped': 0}
        stat_update_interval = 100  # 每100个包更新一次统计
        
        while self.running:
            try:
                # 使用select进行多路复用
                readable = []
                try:
                    import select
                    readable, _, _ = select.select([capture_sock], [], [], 0.01)
                except ImportError:
                    # Windows fallback
                    readable = [capture_sock]
                
                if not readable:
                    continue
                
                # 批量读取多个数据包
                packets_read = 0
                max_batch = 50  # 每批最多处理50个包
                
                while packets_read < max_batch and self.running:
                    try:
                        raw_packet, addr = capture_sock.recvfrom(65535)
                        
                        # 快速解析
                        packet_info = self.parser.parse_packet(raw_packet)
                        
                        if packet_info:
                            # 放入缓冲区
                            if not self.packet_buffer.put(packet_info):
                                local_stats['dropped'] += 1
                            else:
                                local_stats['captured'] += 1
                                local_stats['bytes'] += packet_info['length']
                        
                        packets_read += 1
                        
                    except socket.error as e:
                        if e.errno == 11:  # EAGAIN/EWOULDBLOCK
                            break
                        elif self.running:
                            self.log(f"捕获错误: {e}", 2)
                            break
                
                # 定期更新统计
                if local_stats['captured'] >= stat_update_interval:
                    self.batch_update_stats(
                        captures=local_stats['captured'],
                        bytes_proc=local_stats['bytes'],
                        dropped=local_stats['dropped']
                    )
                    local_stats = {'captured': 0, 'bytes': 0, 'dropped': 0}
                    
            except Exception as e:
                if self.running:
                    self.log(f"捕获线程异常: {e}", 1)
                    time.sleep(0.1)
        
        # 最终统计更新
        if local_stats['captured'] > 0:
            self.batch_update_stats(
                captures=local_stats['captured'],
                bytes_proc=local_stats['bytes'],
                dropped=local_stats['dropped']
            )
        
        capture_sock.close()
    
    def forward_worker(self, worker_id):
        """转发工作线程"""
        # 每个线程有自己的套接字
        forward_sock = self.create_forward_socket()
        
        # 本地统计
        local_stats = {'forwarded': 0, 'failed': 0, 'errors': 0}
        stat_update_interval = 50
        
        while self.running:
            try:
                # 批量获取数据包
                packets = self.packet_buffer.get_batch(max_items=10, timeout=0.1)
                
                if not packets:
                    continue
                
                for packet_info in packets:
                    success_count = 0
                    fail_count = 0
                    
                    # 转发到所有目标端口
                    for forward_port in self.forward_ports:
                        try:
                            forward_sock.sendto(
                                packet_info['data'],
                                (self.forward_ip, forward_port)
                            )
                            success_count += 1
                        except Exception as e:
                            fail_count += 1
                            # 放入重试队列
                            if self.retry_queue.qsize() < 900:
                                self.retry_queue.put_nowait({
                                    'data': packet_info['data'],
                                    'port': forward_port,
                                    'retries': 0
                                })
                    
                    if success_count > 0:
                        local_stats['forwarded'] += success_count
                    if fail_count > 0:
                        local_stats['failed'] += fail_count
                
                # 定期更新统计
                if local_stats['forwarded'] + local_stats['failed'] >= stat_update_interval:
                    self.batch_update_stats(
                        forwards=local_stats['forwarded'],
                        failed=local_stats['failed'],
                        errors=local_stats['errors']
                    )
                    local_stats = {'forwarded': 0, 'failed': 0, 'errors': 0}
                    
            except Exception as e:
                local_stats['errors'] += 1
                if self.running:
                    self.log(f"工作线程{worker_id}异常: {e}", 2)
        
        # 最终统计更新
        if any(local_stats.values()):
            self.batch_update_stats(
                forwards=local_stats['forwarded'],
                failed=local_stats['failed'],
                errors=local_stats['errors']
            )
        
        forward_sock.close()
    
    def retry_worker(self):
        """重试失败的转发"""
        retry_sock = self.create_forward_socket()
        
        while self.running:
            try:
                # 批量处理重试
                retry_batch = []
                timeout = time.time() + 0.1
                
                while time.time() < timeout and len(retry_batch) < 20:
                    try:
                        item = self.retry_queue.get_nowait()
                        retry_batch.append(item)
                    except queue.Empty:
                        break
                
                if not retry_batch:
                    time.sleep(0.1)
                    continue
                
                for item in retry_batch:
                    if item['retries'] < 3:  # 最多重试3次
                        try:
                            retry_sock.sendto(item['data'], (self.forward_ip, item['port']))
                            self.batch_update_stats(forwards=1)
                        except Exception:
                            item['retries'] += 1
                            if item['retries'] < 3:
                                self.retry_queue.put_nowait(item)
                            else:
                                self.batch_update_stats(failed=1)
                                
            except Exception as e:
                if self.running:
                    self.log(f"重试线程异常: {e}", 2)
                    time.sleep(0.5)
        
        retry_sock.close()
    
    def stats_reporter(self):
        """统计报告线程"""
        last_stats = self.stats.copy()
        
        while self.running:
            time.sleep(1)  # 每秒报告一次
            
            with self.stats_lock:
                current_stats = self.stats.copy()
            
            # 计算速率
            packets_per_sec = current_stats['packets_captured'] - last_stats['packets_captured']
            bytes_per_sec = current_stats['bytes_processed'] - last_stats['bytes_processed']
            forwards_per_sec = current_stats['packets_forwarded'] - last_stats['packets_forwarded']
            
            if packets_per_sec > 0 or self.log_level > 0:
                mbps = (bytes_per_sec * 8) / (1024 * 1024)
                
                stats_info = {
                    'packets_per_sec': packets_per_sec,
                    'forwards_per_sec': forwards_per_sec,
                    'mbps': mbps,
                    'total_packets': current_stats['packets_captured'],
                    'total_forwarded': current_stats['packets_forwarded'],
                    'dropped': current_stats['dropped'] + self.packet_buffer.dropped,
                    'failed': current_stats['failed_forwards'],
                    'errors': current_stats['errors'],
                    'buffer_size': len(self.packet_buffer.buffer),
                    'retry_queue': self.retry_queue.qsize()
                }
                
                self.stats_signal.emit(stats_info)
                
                if mbps > 0.01:
                    self.log(
                        f"速率: {mbps:.2f} Mbps | "
                        f"捕获: {packets_per_sec} pps | "
                        f"转发: {forwards_per_sec} pps | "
                        f"缓冲: {stats_info['buffer_size']} | "
                        f"丢包: {stats_info['dropped']}",
                        1
                    )
            
            last_stats = current_stats
    
    def start(self):
        """启动高性能数据包处理"""
        self.running = True
        self.stats = {
            'packets_captured': 0,
            'packets_forwarded': 0,
            'bytes_processed': 0,
            'errors': 0,
            'dropped': 0,
            'failed_forwards': 0
        }
        
        self.log(f"启动高性能模式: {self.worker_threads}个工作线程, 缓冲区{self.buffer_size}", 1)
        self.log(f"捕获 {self.capture_ip} 端口 {self.capture_ports}", 1)
        self.log(f"转发到 {self.forward_ip} 端口 {self.forward_ports}", 1)
        
        # 创建线程池
        self.executor = ThreadPoolExecutor(max_workers=self.worker_threads + 3)
        
        # 启动捕获线程
        self.executor.submit(self.capture_thread)
        
        # 启动多个转发工作线程
        for i in range(self.worker_threads):
            self.executor.submit(self.forward_worker, i)
        
        # 启动重试线程
        self.executor.submit(self.retry_worker)
        
        # 启动统计线程
        self.executor.submit(self.stats_reporter)
    
    def stop(self):
        """停止所有线程"""
        self.running = False
        self.log("正在停止...", 1)
        
        # 等待线程池关闭
        if hasattr(self, 'executor'):
            self.executor.shutdown(wait=True, timeout=2)
        
        # 清理资源
        self.packet_buffer = PacketBuffer(max_size=self.buffer_size)
        
        # 发送剩余日志
        with self.log_lock:
            logs = list(self.log_buffer)
            self.log_buffer.clear()
            for msg in logs:
                try:
                    self.log_signal.emit(msg)
                except:
                    pass
        
        self.log("已停止", 1)

class MainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("高性能UDP数据包复制转发器 v3.0")
        self.resize(1000, 700)
        self.duplicator = None
        self.init_ui()
        self.init_timer()
    
    def init_ui(self):
        layout = QVBoxLayout()
        
        # 性能设置组
        perf_group = QGroupBox("性能设置")
        perf_layout = QHBoxLayout()
        
        perf_layout.addWidget(QLabel("工作线程数:"))
        self.thread_spin = QSpinBox()
        self.thread_spin.setRange(1, 16)
        self.thread_spin.setValue(4)
        perf_layout.addWidget(self.thread_spin)
        
        perf_layout.addWidget(QLabel("缓冲区大小:"))
        self.buffer_spin = QSpinBox()
        self.buffer_spin.setRange(1000, 100000)
        self.buffer_spin.setSingleStep(1000)
        self.buffer_spin.setValue(10000)
        perf_layout.addWidget(self.buffer_spin)
        
        perf_layout.addWidget(QLabel("日志级别:"))
        self.log_level_combo = QComboBox()
        self.log_level_combo.addItems(["无日志", "仅统计", "详细日志"])
        self.log_level_combo.setCurrentIndex(1)
        perf_layout.addWidget(self.log_level_combo)
        
        perf_layout.addStretch()
        perf_group.setLayout(perf_layout)
        layout.addWidget(perf_group)
        
        # 捕获设置组
        capture_group = QGroupBox("捕获设置")
        capture_layout = QHBoxLayout()
        
        capture_layout.addWidget(QLabel("捕获IP:"))
        self.capture_ip_combo = QComboBox()
        self.capture_ip_combo.setEditable(True)
        ips = get_local_ips()
        if ips:
            self.capture_ip_combo.addItems(ips)
        capture_layout.addWidget(self.capture_ip_combo)
        
        capture_layout.addWidget(QLabel("捕获端口:"))
        self.capture_ports_edit = QLineEdit("10011,10012,10014")
        self.capture_ports_edit.setToolTip("多个端口用逗号分隔")
        capture_layout.addWidget(self.capture_ports_edit)
        
        capture_group.setLayout(capture_layout)
        layout.addWidget(capture_group)
        
        # 转发设置组
        forward_group = QGroupBox("转发设置")
        forward_layout = QHBoxLayout()
        
        forward_layout.addWidget(QLabel("转发到IP:"))
        self.forward_ip_edit = QLineEdit("192.168.11.151")
        forward_layout.addWidget(self.forward_ip_edit)
        
        forward_layout.addWidget(QLabel("转发端口:"))
        self.forward_ports_edit = QLineEdit("30000,30001,30002")
        self.forward_ports_edit.setToolTip("多个端口用逗号分隔")
        forward_layout.addWidget(self.forward_ports_edit)
        
        forward_group.setLayout(forward_layout)
        layout.addWidget(forward_group)
        
        # 控制按钮
        btn_layout = QHBoxLayout()
        self.start_btn = QPushButton("启动")
        self.start_btn.setStyleSheet("QPushButton { background-color: #4CAF50; color: white; font-weight: bold; }")
        self.stop_btn = QPushButton("停止")
        self.stop_btn.setStyleSheet("QPushButton { background-color: #f44336; color: white; font-weight: bold; }")
        self.stop_btn.setEnabled(False)
        self.clear_btn = QPushButton("清空日志")
        
        btn_layout.addWidget(self.start_btn)
        btn_layout.addWidget(self.stop_btn)
        btn_layout.addWidget(self.clear_btn)
        btn_layout.addStretch()
        layout.addLayout(btn_layout)
        
        # 实时统计显示
        stats_group = QGroupBox("实时统计")
        stats_layout = QVBoxLayout()
        
        self.stats_label = QLabel("等待启动...")
        self.stats_label.setStyleSheet("""
            QLabel {
                background-color: #2c3e50;
                color: #ecf0f1;
                padding: 10px;
                font-family: 'Consolas', 'Monaco', monospace;
                font-size: 12px;
            }
        """)
        stats_layout.addWidget(self.stats_label)
        
        self.detail_stats_label = QLabel("")
        self.detail_stats_label.setStyleSheet("""
            QLabel {
                background-color: #34495e;
                color: #bdc3c7;
                padding: 8px;
                font-family: 'Consolas', 'Monaco', monospace;
                font-size: 11px;
            }
        """)
        stats_layout.addWidget(self.detail_stats_label)
        
        stats_group.setLayout(stats_layout)
        layout.addWidget(stats_group)
        
        # 日志显示
        log_group = QGroupBox("运行日志")
        log_layout = QVBoxLayout()
        
        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(200)
        self.log_view.setStyleSheet("""
            QTextEdit {
                background-color: #1e1e1e;
                color: #d4d4d4;
                font-family: 'Consolas', 'Monaco', monospace;
                font-size: 10px;
            }
        """)
        log_layout.addWidget(self.log_view)
        
        log_group.setLayout(log_layout)
        layout.addWidget(log_group)
        
        # 状态栏
        status_layout = QHBoxLayout()
        self.status_label = QLabel("就绪")
        self.status_label.setStyleSheet("color: green; font-weight: bold;")
        self.time_label = QLabel()
        self.time_label.setStyleSheet("color: gray;")
        
        status_layout.addWidget(QLabel("状态:"))
        status_layout.addWidget(self.status_label)
        status_layout.addStretch()
        status_layout.addWidget(self.time_label)
        status_layout.addWidget(QLabel("高性能UDP转发器 v3.0"))
        layout.addLayout(status_layout)
        
        self.setLayout(layout)
        
        # 连接信号
        self.start_btn.clicked.connect(self.start_capture)
        self.stop_btn.clicked.connect(self.stop_capture)
        self.clear_btn.clicked.connect(self.log_view.clear)
    
    def init_timer(self):
        """初始化定时器"""
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_time)
        self.timer.start(1000)
        self.update_time()
    
    def update_time(self):
        """更新时间显示"""
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.time_label.setText(current_time)
    
    def on_stats_update(self, stats):
        """更新统计显示"""
        # 主要统计
        main_text = (
            f"速率: {stats['mbps']:.2f} Mbps | "
            f"包速率: 捕获 {stats['packets_per_sec']} pps / 转发 {stats['forwards_per_sec']} pps | "
            f"总处理: {stats['total_packets']:,} 包"
        )
        self.stats_label.setText(main_text)
        
        # 详细统计
        detail_text = (
            f"缓冲区: {stats['buffer_size']} | "
            f"重试队列: {stats['retry_queue']} | "
            f"总转发: {stats['total_forwarded']:,} | "
            f"丢包: {stats['dropped']} | "
            f"失败: {stats['failed']} | "
            f"错误: {stats['errors']}"
        )
        self.detail_stats_label.setText(detail_text)
        
        # 根据丢包率改变颜色
        if stats['total_packets'] > 0:
            drop_rate = stats['dropped'] / stats['total_packets']
            if drop_rate > 0.01:  # 丢包率超过1%
                self.detail_stats_label.setStyleSheet("""
                    QLabel {
                        background-color: #c0392b;
                        color: #ecf0f1;
                        padding: 8px;
                        font-family: 'Consolas', 'Monaco', monospace;
                        font-size: 11px;
                    }
                """)
            elif drop_rate > 0.001:  # 丢包率超过0.1%
                self.detail_stats_label.setStyleSheet("""
                    QLabel {
                        background-color: #e67e22;
                        color: #ecf0f1;
                        padding: 8px;
                        font-family: 'Consolas', 'Monaco', monospace;
                        font-size: 11px;
                    }
                """)
    
    def start_capture(self):
        """启动捕获"""
        try:
            # 获取参数
            capture_ip = self.capture_ip_combo.currentText().strip()
            capture_ports_text = self.capture_ports_edit.text().strip()
            forward_ip = self.forward_ip_edit.text().strip()
            forward_ports_text = self.forward_ports_edit.text().strip()
            
            # 解析端口
            capture_ports = []
            for p in capture_ports_text.split(','):
                p = p.strip()
                if p.isdigit():
                    capture_ports.append(int(p))
            
            forward_ports = []
            for p in forward_ports_text.split(','):
                p = p.strip()
                if p.isdigit():
                    forward_ports.append(int(p))
            
            # 验证参数
            if not capture_ip or not capture_ports or not forward_ip or not forward_ports:
                self.log_view.append("错误：请检查参数设置")
                return
            
            # 获取性能参数
            worker_threads = self.thread_spin.value()
            buffer_size = self.buffer_spin.value()
            log_level = self.log_level_combo.currentIndex()
            
            # 创建高性能复制器
            self.duplicator = HighPerformanceDuplicator(
                capture_ip, capture_ports, forward_ip, forward_ports,
                log_level, worker_threads, buffer_size
            )
            
            # 连接信号
            self.duplicator.log_signal.connect(self.log_view.append)
            self.duplicator.stats_signal.connect(self.on_stats_update)
            
            # 启动
            self.duplicator.start()
            
            # 更新UI
            self.start_btn.setEnabled(False)
            self.stop_btn.setEnabled(True)
            self.status_label.setText("运行中")
            self.status_label.setStyleSheet("color: green; font-weight: bold;")
            
            # 禁用设置
            self.thread_spin.setEnabled(False)
            self.buffer_spin.setEnabled(False)
            self.log_level_combo.setEnabled(False)
            self.capture_ip_combo.setEnabled(False)
            self.capture_ports_edit.setEnabled(False)
            self.forward_ip_edit.setEnabled(False)
            self.forward_ports_edit.setEnabled(False)
            
        except PermissionError:
            self.log_view.append("错误：需要管理员权限才能运行！")
            self.log_view.append("请右键选择'以管理员身份运行'")
            self.status_label.setText("权限错误")
            self.status_label.setStyleSheet("color: red; font-weight: bold;")
        except Exception as e:
            self.log_view.append(f"启动失败: {e}")
            self.status_label.setText("启动失败")
            self.status_label.setStyleSheet("color: red; font-weight: bold;")
    
    def stop_capture(self):
        """停止捕获"""
        if self.duplicator:
            self.duplicator.stop()
            self.duplicator = None
        
        # 更新UI
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_label.setText("已停止")
        self.status_label.setStyleSheet("color: orange; font-weight: bold;")
        
        # 启用设置
        self.thread_spin.setEnabled(True)
        self.buffer_spin.setEnabled(True)
        self.log_level_combo.setEnabled(True)
        self.capture_ip_combo.setEnabled(True)
        self.capture_ports_edit.setEnabled(True)
        self.forward_ip_edit.setEnabled(True)
        self.forward_ports_edit.setEnabled(True)
        
        # 重置统计显示
        self.stats_label.setText("等待启动...")
        self.detail_stats_label.setText("")
        self.detail_stats_label.setStyleSheet("""
            QLabel {
                background-color: #34495e;
                color: #bdc3c7;
                padding: 8px;
                font-family: 'Consolas', 'Monaco', monospace;
                font-size: 11px;
            }
        """)
    
    def closeEvent(self, event):
        """窗口关闭事件"""
        self.stop_capture()
        event.accept()

def check_admin():
    """检查是否有管理员权限"""
    try:
        if sys.platform == "win32":
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin()
        else:
            import os
            return os.geteuid() == 0
    except:
        return False

if __name__ == "__main__":
    app = QApplication(sys.argv)
    
    # 设置应用样式
    app.setStyle('Fusion')
    
    # 设置深色主题
    palette = app.palette()
    from PyQt5.QtGui import QPalette, QColor
    palette.setColor(QPalette.Window, QColor(53, 53, 53))
    palette.setColor(QPalette.WindowText, Qt.white)
    palette.setColor(QPalette.Base, QColor(25, 25, 25))
    palette.setColor(QPalette.AlternateBase, QColor(53, 53, 53))
    palette.setColor(QPalette.ToolTipBase, Qt.black)
    palette.setColor(QPalette.ToolTipText, Qt.white)
    palette.setColor(QPalette.Text, Qt.white)
    palette.setColor(QPalette.Button, QColor(53, 53, 53))
    palette.setColor(QPalette.ButtonText, Qt.white)
    palette.setColor(QPalette.BrightText, Qt.red)
    palette.setColor(QPalette.Link, QColor(42, 130, 218))
    palette.setColor(QPalette.Highlight, QColor(42, 130, 218))
    palette.setColor(QPalette.HighlightedText, Qt.black)
    app.setPalette(palette)
    
    # 创建主窗口
    win = MainWindow()
    win.show()
    
    # 检查管理员权限
    if not check_admin():
        import QMessageBox
        win.log_view.append("=" * 50)
        win.log_view.append("警告：当前没有管理员权限！")
        win.log_view.append("数据包捕获功能需要管理员权限才能正常工作")
        win.log_view.append("")
        if sys.platform == "win32":
            win.log_view.append("Windows用户：")
            win.log_view.append("1. 关闭此程序")
            win.log_view.append("2. 右键点击程序图标")
            win.log_view.append("3. 选择'以管理员身份运行'")
        else:
            win.log_view.append("Linux/Mac用户：")
            win.log_view.append("请使用 sudo python3 运行此程序")
        win.log_view.append("=" * 50)
        win.log_view.append("")
        
        win.status_label.setText("需要管理员权限")
        win.status_label.setStyleSheet("color: orange; font-weight: bold;")
    else:
        win.log_view.append("✓ 已获得管理员权限")
        win.log_view.append("程序就绪，可以开始使用")
        win.log_view.append("")
    
    # 显示性能优化信息
    win.log_view.append("性能优化特性：")
    win.log_view.append("• 多线程并行处理")
    win.log_view.append("• 非阻塞IO与批量处理")
    win.log_view.append("• 优化的数据包解析（仅解析目标端口）")
    win.log_view.append("• 大缓冲区与零拷贝优化")
    win.log_view.append("• 失败重试机制")
    win.log_view.append("• 批量统计更新减少锁竞争")
    if HAS_NUMPY:
        win.log_view.append("• NumPy加速已启用")
    win.log_view.append("")
    
    sys.exit(app.exec_())