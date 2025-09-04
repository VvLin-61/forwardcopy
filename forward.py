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
    QLabel, QPushButton, QLineEdit, QTextEdit, QComboBox, QSpinBox, QGroupBox)
from PyQt5.QtCore import pyqtSignal, QObject, QTimer, Qt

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
    def __init__(self, max_size=5000):  # 减小缓冲区默认大小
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
    
    def get_batch(self, max_items=5, timeout=0.1):  # 减小批量大小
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
    
    def __init__(self, capture_ip, capture_ports, forward_ip, forward_ports, 
                 log_level=1, worker_threads=2, buffer_size=5000):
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
        """创建优化的原始套接字，添加过滤器避免RDP干扰"""
        try:
            if sys.platform == "win32":
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)  # 只捕获UDP
                sock.bind((self.capture_ip, 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                
                # 适中的接收缓冲区
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)  # 1MB
                
                # 启用混杂模式（仅UDP）
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            else:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))
                # Linux下添加端口过滤
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
                
            # 设置接收超时避免阻塞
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
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 512 * 1024)  # 512KB
        return sock
    
    def capture_thread(self):
        """捕获线程 - 添加活跃度检测"""
        capture_sock = self.create_optimized_socket()
        
        # 统计缓存
        local_stats = {'captured': 0, 'bytes': 0, 'dropped': 0, 'duplicates': 0}
        stat_update_interval = 50
        
        while self.running:
            try:
                packets_read = 0
                max_batch = 20  # 减小批量大小
                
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
                            # 可能是被过滤的重复包
                            local_stats['duplicates'] += 1
                        
                        packets_read += 1
                        
                    except socket.timeout:
                        break  # 超时退出内层循环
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
        
        capture_sock.close()
    
    def forward_worker(self, worker_id):
        """转发工作线程 - 添加数据流检测"""
        forward_sock = self.create_forward_socket()
        
        # 本地统计
        local_stats = {'forwarded': 0, 'errors': 0}
        stat_update_interval = 25
        
        while self.running:
            try:
                # 检查数据流是否停止
                current_time = time.time()
                if current_time - self.last_capture_time > self.no_data_threshold:
                    # 如果超过阈值时间没有新数据，清空缓冲区
                    if len(self.packet_buffer.buffer) > 0:
                        self.packet_buffer.clear()
                        self.log(f"检测到数据流停止，清空缓冲区", 2)
                    time.sleep(0.5)
                    continue
                
                # 批量获取数据包（减小批量）
                packets = self.packet_buffer.get_batch(max_items=5, timeout=0.2)
                
                if not packets:
                    continue
                
                for packet_info in packets:
                    # 检查包的时效性（丢弃过旧的包）
                    if current_time - packet_info['timestamp'] > 1.0:
                        continue  # 跳过超过1秒的旧包
                    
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
        
        forward_sock.close()
    
    def stats_reporter(self):
        """统计报告线程"""
        last_stats = self.stats.copy()
        
        while self.running:
            time.sleep(1)
            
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
                
                self.stats_signal.emit(stats_info)
                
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
        self.running = False
        self.log("正在停止...", 1)
        
        # 清空缓冲区
        self.packet_buffer.clear()
        
        # 等待线程池关闭
        if hasattr(self, 'executor'):
            self.executor.shutdown(wait=True, timeout=3)
        
        self.log("已停止", 1)

class MainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("UDP数据包复制转发器 v3.1")
        self.resize(900, 600)
        self.duplicator = None
        self.init_ui()
        self.init_timer()
    
    def init_ui(self):
        layout = QVBoxLayout()
        
        # 性能设置组
        perf_group = QGroupBox("设置")
        perf_layout = QHBoxLayout()
        
        perf_layout.addWidget(QLabel("工作线程:"))
        self.thread_spin = QSpinBox()
        self.thread_spin.setRange(1, 4)
        self.thread_spin.setValue(2)
        perf_layout.addWidget(self.thread_spin)
        
        perf_layout.addWidget(QLabel("缓冲区:"))
        self.buffer_spin = QSpinBox()
        self.buffer_spin.setRange(1000, 20000)
        self.buffer_spin.setSingleStep(1000)
        self.buffer_spin.setValue(5000)
        perf_layout.addWidget(self.buffer_spin)
        
        perf_layout.addWidget(QLabel("日志级别:"))
        self.log_level_combo = QComboBox()
        self.log_level_combo.addItems(["无日志", "仅统计", "详细"])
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
        capture_layout.addWidget(self.capture_ports_edit)
        
        capture_group.setLayout(capture_layout)
        layout.addWidget(capture_group)
        
        # 转发设置组
        forward_group = QGroupBox("转发设置")
        forward_layout = QHBoxLayout()
        
        forward_layout.addWidget(QLabel("转发到:"))
        self.forward_ip_edit = QLineEdit("192.168.11.151")
        forward_layout.addWidget(self.forward_ip_edit)
        
        forward_layout.addWidget(QLabel("转发端口:"))
        self.forward_ports_edit = QLineEdit("30000,30001,30002")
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
        self.log_view.document().setMaximumBlockCount(100)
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
        current_time = datetime.now().strftime("%H:%M:%S")
        self.time_label.setText(current_time)
    
    def on_stats_update(self, stats):
        """更新统计显示"""
        # 数据流状态指示
        status_indicator = "🟢" if stats['data_active'] else "🔴"
        
        # 主要统计
        main_text = (
            f"{status_indicator} 速率: {stats['mbps']:.2f} Mbps | "
            f"捕获: {stats['packets_per_sec']} pps | "
            f"转发: {stats['forwards_per_sec']} pps | "
            f"总处理: {stats['total_packets']:,}"
        )
        self.stats_label.setText(main_text)
        
        # 详细统计
        detail_text = (
            f"缓冲区: {stats['buffer_size']} | "
            f"总转发: {stats['total_forwarded']:,} | "
            f"丢包: {stats['dropped']} | "
            f"重复过滤: {stats['duplicates_filtered']} | "
            f"错误: {stats['errors']}"
        )
        self.detail_stats_label.setText(detail_text)
        
        # 根据数据流状态改变背景色
        if not stats['data_active'] and stats['buffer_size'] == 0:
            self.detail_stats_label.setStyleSheet("""
                QLabel {
                    background-color: #27ae60;
                    color: #ecf0f1;
                    padding: 8px;
                    font-family: 'Consolas', 'Monaco', monospace;
                    font-size: 11px;
                }
            """)
        elif stats['dropped'] > stats['total_packets'] * 0.01:  # 丢包率超过1%
            self.detail_stats_label.setStyleSheet("""
                QLabel {
                    background-color: #e74c3c;
                    color: #ecf0f1;
                    padding: 8px;
                    font-family: 'Consolas', 'Monaco', monospace;
                    font-size: 11px;
                }
            """)
        else:
            self.detail_stats_label.setStyleSheet("""
                QLabel {
                    background-color: #34495e;
                    color: #bdc3c7;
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
            
            # 创建复制器
            self.duplicator = UDPPacketDuplicator(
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
            for widget in [self.thread_spin, self.buffer_spin, self.log_level_combo,
                          self.capture_ip_combo, self.capture_ports_edit,
                          self.forward_ip_edit, self.forward_ports_edit]:
                widget.setEnabled(False)
            
        except PermissionError:
            self.log_view.appendPlainText("错误：需要管理员权限！")
            self.status_label.setText("权限错误")
            self.status_label.setStyleSheet("color: red; font-weight: bold;")
        except Exception as e:
            self.log_view.appendPlainText(f"启动失败: {e}")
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
        for widget in [self.thread_spin, self.buffer_spin, self.log_level_combo,
                      self.capture_ip_combo, self.capture_ports_edit,
                      self.forward_ip_edit, self.forward_ports_edit]:
            widget.setEnabled(True)
        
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
    
    sys.exit(app.exec_())