import threading
import queue
import time
from datetime import datetime
from typing import List, Dict, Callable, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import logging

logger = logging.getLogger(__name__)

@dataclass
class Task:
    task_id: str
    task_type: str
    function: Callable
    args: tuple = ()
    kwargs: dict = None
    priority: int = 5
    created_at: datetime = None
    
    def __post_init__(self):
        if self.kwargs is None:
            self.kwargs = {}
        if self.created_at is None:
            self.created_at = datetime.now()

class ThreadPool:
    def __init__(self, num_threads: int = 8, queue_size: int = 1000):
        self.num_threads = num_threads
        self.task_queue: queue.PriorityQueue = queue.PriorityQueue(maxsize=queue_size)
        self.executor = ThreadPoolExecutor(max_workers=num_threads, thread_name_prefix="ThreatDetection")
        self.tasks: Dict[str, Task] = {}
        self.completed_tasks: List[Dict] = []
        self.failed_tasks: List[Dict] = []
        self.running = False
        self.worker_threads: List[threading.Thread] = []
        self.lock = threading.Lock()
        
    def start(self):
        self.running = True
        for i in range(self.num_threads):
            worker = threading.Thread(target=self._worker, daemon=True, name=f"Worker-{i}")
            worker.start()
            self.worker_threads.append(worker)
        logger.info(f"ThreadPool started with {self.num_threads} workers")
    
    def stop(self, wait: bool = True):
        self.running = False
        if wait:
            for worker in self.worker_threads:
                worker.join(timeout=5)
        logger.info("ThreadPool stopped")
    
    def submit_task(self, task: Task) -> bool:
        try:
            self.task_queue.put((-task.priority, time.time(), task), block=False)
            with self.lock:
                self.tasks[task.task_id] = task
            return True
        except queue.Full:
            logger.warning(f"Task queue full, rejecting task {task.task_id}")
            return False
    
    def _worker(self):
        while self.running:
            try:
                _, _, task = self.task_queue.get(timeout=1)
                
                try:
                    result = task.function(*task.args, **task.kwargs)
                    
                    with self.lock:
                        self.completed_tasks.append({
                            'task_id': task.task_id,
                            'type': task.task_type,
                            'status': 'completed',
                            'result': result,
                            'completed_at': datetime.now().isoformat(),
                            'duration_seconds': (datetime.now() - task.created_at).total_seconds()
                        })
                
                except Exception as e:
                    logger.error(f"Task {task.task_id} failed: {e}")
                    with self.lock:
                        self.failed_tasks.append({
                            'task_id': task.task_id,
                            'type': task.task_type,
                            'status': 'failed',
                            'error': str(e),
                            'failed_at': datetime.now().isoformat()
                        })
            
            except queue.Empty:
                continue
    
    def submit_parallel_tasks(self, tasks: List[Task]) -> List[str]:
        task_ids = []
        for task in tasks:
            if self.submit_task(task):
                task_ids.append(task.task_id)
        return task_ids
    
    def get_task_status(self, task_id: str) -> Optional[Dict]:
        with self.lock:
            if task_id in self.tasks:
                return {'status': 'queued', 'task_id': task_id}
            
            for completed in self.completed_tasks:
                if completed['task_id'] == task_id:
                    return completed
            
            for failed in self.failed_tasks:
                if failed['task_id'] == task_id:
                    return failed
        
        return None
    
    def get_stats(self) -> Dict:
        with self.lock:
            return {
                'num_threads': self.num_threads,
                'queued_tasks': self.task_queue.qsize(),
                'total_tasks_submitted': len(self.tasks),
                'completed_tasks': len(self.completed_tasks),
                'failed_tasks': len(self.failed_tasks),
                'recent_completed': self.completed_tasks[-5:] if self.completed_tasks else []
            }

class AlertProcessor:
    def __init__(self, thread_pool: ThreadPool, num_workers: int = 4):
        self.thread_pool = thread_pool
        self.num_workers = num_workers
    
    def process_alerts_parallel(self, alerts: List[Dict], processing_function: Callable) -> List[str]:
        tasks = []
        batch_size = max(1, len(alerts) // self.num_workers)
        
        for i in range(0, len(alerts), batch_size):
            batch = alerts[i:i + batch_size]
            task = Task(
                task_id=f"alert_batch_{i}_{datetime.now().timestamp()}",
                task_type='alert_processing',
                function=processing_function,
                args=(batch,),
                priority=5
            )
            tasks.append(task)
        
        return self.thread_pool.submit_parallel_tasks(tasks)

class RuleEvaluationEngine:
    def __init__(self, thread_pool: ThreadPool, num_workers: int = 4):
        self.thread_pool = thread_pool
        self.num_workers = num_workers
    
    def evaluate_rules_parallel(self, events: List[Dict], rules: List[Any], evaluation_function: Callable) -> List[str]:
        tasks = []
        
        for idx, rule in enumerate(rules):
            task = Task(
                task_id=f"rule_eval_{rule.rule_id}_{datetime.now().timestamp()}",
                task_type='rule_evaluation',
                function=evaluation_function,
                args=(events, rule),
                priority=7 - min(idx, 3)
            )
            tasks.append(task)
        
        return self.thread_pool.submit_parallel_tasks(tasks)

class HuntingTaskExecutor:
    def __init__(self, thread_pool: ThreadPool, num_workers: int = 4):
        self.thread_pool = thread_pool
        self.num_workers = num_workers
    
    def execute_hunts_parallel(self, hunts: List[Dict], hunt_function: Callable) -> List[str]:
        tasks = []
        
        for hunt in hunts:
            task = Task(
                task_id=f"hunt_{hunt.get('id', hash(str(hunt)))}_{datetime.now().timestamp()}",
                task_type='threat_hunting',
                function=hunt_function,
                args=(hunt,),
                priority=6
            )
            tasks.append(task)
        
        return self.thread_pool.submit_parallel_tasks(tasks)

class ParallelAnalyzer:
    def __init__(self, thread_pool: ThreadPool = None, num_workers: int = 8):
        self.thread_pool = thread_pool or ThreadPool(num_threads=num_workers)
        self.num_workers = num_workers
        self.analysis_results: Dict[str, Any] = {}
        self.lock = threading.Lock()
    
    def analyze_events_in_parallel(self, events: List[Dict], analyzers: List[Callable]) -> Dict[str, Any]:
        futures = {}
        
        for analyzer_name, analyzer_func in [(f.__name__, f) for f in analyzers]:
            future = self.thread_pool.executor.submit(analyzer_func, events)
            futures[analyzer_name] = future
        
        results = {}
        for analyzer_name, future in futures.items():
            try:
                result = future.result(timeout=30)
                results[analyzer_name] = {'status': 'completed', 'result': result}
            except Exception as e:
                results[analyzer_name] = {'status': 'failed', 'error': str(e)}
        
        with self.lock:
            self.analysis_results.update(results)
        
        return results
    
    def batch_analyze(self, data_batches: List[List[Dict]], analysis_func: Callable) -> Dict[str, Any]:
        futures = {}
        
        for idx, batch in enumerate(data_batches):
            future = self.thread_pool.executor.submit(analysis_func, batch)
            futures[f"batch_{idx}"] = future
        
        results = {}
        for batch_id, future in futures.items():
            try:
                result = future.result(timeout=30)
                results[batch_id] = result
            except Exception as e:
                results[batch_id] = {'error': str(e)}
        
        return results
    
    def get_stats(self) -> Dict:
        with self.lock:
            return {
                'analysis_results_stored': len(self.analysis_results),
                'thread_pool_stats': self.thread_pool.get_stats() if self.thread_pool else {}
            }

class AsyncEventProcessor:
    def __init__(self, num_workers: int = 4):
        self.num_workers = num_workers
        self.event_queue: queue.Queue = queue.Queue()
        self.processed_events: List[Dict] = []
        self.processing_callbacks: List[Callable] = []
        self.running = False
        self.processor_threads: List[threading.Thread] = []
    
    def register_callback(self, callback: Callable):
        self.processing_callbacks.append(callback)
    
    def start(self):
        self.running = True
        for i in range(self.num_workers):
            worker = threading.Thread(target=self._process_events, daemon=True)
            worker.start()
            self.processor_threads.append(worker)
        logger.info(f"AsyncEventProcessor started with {self.num_workers} workers")
    
    def stop(self):
        self.running = False
        for worker in self.processor_threads:
            worker.join(timeout=5)
        logger.info("AsyncEventProcessor stopped")
    
    def submit_event(self, event: Dict) -> bool:
        try:
            self.event_queue.put(event, block=False)
            return True
        except queue.Full:
            return False
    
    def submit_events_batch(self, events: List[Dict]) -> int:
        count = 0
        for event in events:
            if self.submit_event(event):
                count += 1
        return count
    
    def _process_events(self):
        while self.running:
            try:
                event = self.event_queue.get(timeout=1)
                
                for callback in self.processing_callbacks:
                    try:
                        callback(event)
                    except Exception as e:
                        logger.error(f"Callback error: {e}")
                
                self.processed_events.append({
                    'event': event,
                    'processed_at': datetime.now().isoformat()
                })
            
            except queue.Empty:
                continue
    
    def get_stats(self) -> Dict:
        return {
            'queued_events': self.event_queue.qsize(),
            'processed_events': len(self.processed_events),
            'callbacks_registered': len(self.processing_callbacks)
        }
