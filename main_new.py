# 优化的线程配置建议

class OptimizedThreadConfig:
    """基于网络性能的线程配置优化"""
    
    def __init__(self, target_mbps=25, avg_packet_size=1000, cpu_cores=None):
        self.target_mbps = target_mbps
        self.avg_packet_size = avg_packet_size
        self.cpu_cores = cpu_cores or self.get_cpu_cores()
        
    def get_cpu_cores(self):
        import os
        return os.cpu_count() or 4
    
    def calculate_optimal_threads(self):
        """计算最优线程数"""
        
        # 计算预期的包处理速率
        bytes_per_sec = (self.target_mbps * 1024 * 1024) / 8
        packets_per_sec = bytes_per_sec / self.avg_packet_size
        
        # 线程配置建议
        config = {
            'capture_threads': 1,  # 单个捕获线程通常最优
            'forward_workers': self.calculate_forward_workers(packets_per_sec),
            'retry_workers': 1,    # 单个重试线程足够
            'stats_workers': 1,    # 单个统计线程
            'total_recommended': 0
        }
        
        # 转发工作线程数计算
        # 基于经验：每个线程大约能处理1000-2000包/秒
        base_workers = max(2, min(8, self.cpu_cores // 2))  # 基础工作线程
        
        if packets_per_sec > 2000:
            # 高负载情况，增加工作线程
            config['forward_workers'] = min(12, self.cpu_cores - 2)
        elif packets_per_sec > 1000:
            # 中等负载
            config['forward_workers'] = min(6, base_workers)
        else:
            # 低负载
            config['forward_workers'] = min(4, base_workers)
            
        config['total_recommended'] = (
            config['capture_threads'] + 
            config['forward_workers'] + 
            config['retry_workers'] + 
            config['stats_workers']
        )
        
        return config
    
    def calculate_forward_workers(self, packets_per_sec):
        """专门计算转发工作线程数"""
        
        # 每个工作线程的处理能力估算
        packets_per_thread_per_sec = 1500  # 保守估计
        
        # 基于处理能力的线程数
        needed_by_load = int(packets_per_sec / packets_per_thread_per_sec) + 1
        
        # 基于CPU核心数的限制
        max_by_cpu = max(2, self.cpu_cores - 3)  # 保留核心给其他线程
        
        # 基于网络I/O特性的优化
        # UDP发送是相对轻量的操作，不需要太多线程
        optimal = min(needed_by_load, max_by_cpu, 8)  # 最多8个转发线程
        
        return max(2, optimal)  # 至少2个线程


class PerformanceOptimizedDuplicator:
    """性能优化的数据包复制器"""
    
    def __init__(self, capture_ip, capture_ports, forward_ip, forward_ports,
                 auto_optimize=True):
        
        if auto_optimize:
            # 自动优化线程配置
            optimizer = OptimizedThreadConfig(target_mbps=25, avg_packet_size=1000)
            self.thread_config = optimizer.calculate_optimal_threads()
            
            print(f"自动优化的线程配置：")
            print(f"  捕获线程: {self.thread_config['capture_threads']}")
            print(f"  转发工作线程: {self.thread_config['forward_workers']}")
            print(f"  重试线程: {self.thread_config['retry_workers']}")
            print(f"  统计线程: {self.thread_config['stats_workers']}")
            print(f"  总线程数: {self.thread_config['total_recommended']}")
        else:
            # 使用默认配置
            self.thread_config = {
                'forward_workers': 4
            }
    
    def get_optimized_buffer_size(self):
        """计算优化的缓冲区大小"""
        # 基于25Mbps和预期延迟计算
        max_delay_ms = 100  # 最大100ms延迟
        bytes_per_ms = (25 * 1024 * 1024 / 8) / 1000
        packets_per_ms = bytes_per_ms / 1000  # 假设平均包大小1000字节
        
        buffer_size = int(packets_per_ms * max_delay_ms * 1.5)  # 150%余量
        return max(1000, min(50000, buffer_size))  # 限制在合理范围内


# 网络性能监控和自适应调整
class NetworkPerformanceMonitor:
    """网络性能监控器"""
    
    def __init__(self):
        self.latency_samples = []
        self.throughput_samples = []
        self.drop_rate_samples = []
        
    def should_adjust_threads(self, current_stats):
        """判断是否需要调整线程数"""
        
        # 检查丢包率
        if current_stats.get('dropped', 0) > 0 and current_stats.get('total_packets', 0) > 1000:
            drop_rate = current_stats['dropped'] / current_stats['total_packets']
            if drop_rate > 0.01:  # 丢包率超过1%
                return "increase"  # 建议增加线程
                
        # 检查缓冲区使用率
        buffer_usage = current_stats.get('buffer_size', 0)
        if buffer_usage > 5000:  # 缓冲区积压严重
            return "increase"
            
        # 检查CPU使用率（如果可获取）
        # 这里可以集成psutil库来监控CPU使用率
        
        return "optimal"  # 当前配置最优


# 具体的线程数建议
def get_thread_recommendations_for_25mbps():
    """针对25Mbps UDP流量的具体线程建议"""
    
    recommendations = {
        "低端设备": {
            "cpu_cores": "<=4",
            "capture_threads": 1,
            "forward_workers": 2,
            "total_threads": 4,
            "buffer_size": 5000,
            "note": "适用于低端设备或虚拟机环境"
        },
        
        "中端设备": {
            "cpu_cores": "4-8",
            "capture_threads": 1,
            "forward_workers": 4,
            "total_threads": 6,
            "buffer_size": 10000,
            "note": "大多数桌面设备的推荐配置"
        },
        
        "高端设备": {
            "cpu_cores": ">=8",
            "capture_threads": 1,
            "forward_workers": 6,
            "total_threads": 8,
            "buffer_size": 20000,
            "note": "高性能设备，有余量处理突发流量"
        },
        
        "服务器级别": {
            "cpu_cores": ">=16",
            "capture_threads": 1,
            "forward_workers": 8,
            "total_threads": 10,
            "buffer_size": 50000,
            "note": "服务器环境，最大化并发处理能力"
        }
    }
    
    return recommendations


# 性能测试和调优建议
def performance_tuning_tips():
    """性能调优建议"""
    
    tips = {
        "线程优化": [
            "对于25Mbps UDP流量，4-6个转发工作线程通常是最优的",
            "单个捕获线程通常足够，多个捕获线程可能产生竞争",
            "避免线程数超过CPU核心数太多，会增加上下文切换开销",
        ],
        
        "系统优化": [
            "调整系统的UDP接收缓冲区大小",
            "使用NAPI或类似的网络轮询技术",
            "考虑CPU亲和性设置，将关键线程绑定到特定CPU核心",
        ],
        
        "应用优化": [
            "使用无锁或低锁争用的数据结构",
            "批处理数据包，减少系统调用次数",
            "预分配内存，避免频繁的内存分配释放",
        ]
    }
    
    return tips

# 使用示例
if __name__ == "__main__":
    # 获取优化建议
    optimizer = OptimizedThreadConfig(target_mbps=25, avg_packet_size=1000)
    config = optimizer.calculate_optimal_threads()
    
    print("25Mbps UDP流量的线程配置建议：")
    print(f"转发工作线程: {config['forward_workers']}")
    print(f"总线程数: {config['total_recommended']}")
    
    # 获取设备配置建议
    recommendations = get_thread_recommendations_for_25mbps()
    print("\n不同设备配置建议：")
    for device_type, config in recommendations.items():
        print(f"\n{device_type}:")
        for key, value in config.items():
            print(f"  {key}: {value}")