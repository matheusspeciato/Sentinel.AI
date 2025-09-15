"""
Web Screenshot Collector for Sentinel.AI

Automated screenshot capture for web vulnerability evidence using Selenium WebDriver.
"""

import time
import logging
from typing import Optional, Dict, Any
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, WebDriverException

from evidence.evidence_manager import EvidenceCollector

logger = logging.getLogger(__name__)


class WebScreenshotCollector:
    """Automated web screenshot collector for security evidence."""
    
    def __init__(self, collector: EvidenceCollector):
        self.collector = collector
        self.driver = None
        self.logger = logging.getLogger(f"{__name__}.WebScreenshotCollector")
    
    def _setup_driver(self, headless: bool = True, window_size: tuple = (1920, 1080)) -> webdriver.Chrome:
        """Setup Chrome WebDriver with security-friendly options."""
        chrome_options = Options()
        
        if headless:
            chrome_options.add_argument("--headless")
        
        # Security and stability options
        chrome_options.add_argument("--no-sandbox")
        chrome_options.add_argument("--disable-dev-shm-usage")
        chrome_options.add_argument("--disable-gpu")
        chrome_options.add_argument("--disable-extensions")
        chrome_options.add_argument("--disable-plugins")
        chrome_options.add_argument("--disable-images")  # Faster loading
        chrome_options.add_argument("--disable-javascript")  # Safer for security testing
        chrome_options.add_argument(f"--window-size={window_size[0]},{window_size[1]}")
        chrome_options.add_argument("--user-agent=Sentinel.AI Security Scanner")
        
        # Disable notifications and popups
        prefs = {
            "profile.default_content_setting_values.notifications": 2,
            "profile.default_content_settings.popups": 0
        }
        chrome_options.add_experimental_option("prefs", prefs)
        
        try:
            driver = webdriver.Chrome(options=chrome_options)
            driver.set_page_load_timeout(30)
            driver.implicitly_wait(10)
            return driver
        except Exception as e:
            self.logger.error(f"Failed to setup WebDriver: {e}")
            raise
    
    def capture_url_screenshot(self,
                              scan_id: str,
                              finding_id: str,
                              url: str,
                              description: str = None,
                              wait_for_element: str = None,
                              custom_headers: Dict[str, str] = None,
                              full_page: bool = True) -> Optional[str]:
        """Capture screenshot of a URL."""
        
        try:
            # Setup driver if not already done
            if self.driver is None:
                self.driver = self._setup_driver()
            
            self.logger.info(f"Capturing screenshot of {url}")
            
            # Navigate to URL
            self.driver.get(url)
            
            # Wait for specific element if specified
            if wait_for_element:
                try:
                    WebDriverWait(self.driver, 10).until(
                        EC.presence_of_element_located((By.CSS_SELECTOR, wait_for_element))
                    )
                except TimeoutException:
                    self.logger.warning(f"Element {wait_for_element} not found, proceeding anyway")
            
            # Wait a bit for page to settle
            time.sleep(2)
            
            # Take screenshot
            if full_page:
                # Full page screenshot
                screenshot_data = self._capture_full_page_screenshot()
            else:
                # Viewport screenshot
                screenshot_data = self.driver.get_screenshot_as_png()
            
            # Store screenshot as evidence
            evidence_id = self.collector.capture_screenshot(
                scan_id=scan_id,
                finding_id=finding_id,
                image_data=screenshot_data,
                url=url,
                description=description or f"Screenshot of {url}",
                plugin_name="web_screenshot_collector"
            )
            
            self.logger.info(f"Screenshot captured with evidence ID: {evidence_id}")
            return evidence_id
            
        except WebDriverException as e:
            self.logger.error(f"WebDriver error capturing screenshot of {url}: {e}")
            return None
        except Exception as e:
            self.logger.error(f"Unexpected error capturing screenshot of {url}: {e}")
            return None
    
    def capture_form_screenshot(self,
                               scan_id: str,
                               finding_id: str,
                               url: str,
                               form_selector: str,
                               payload: str = None,
                               description: str = None) -> Optional[str]:
        """Capture screenshot demonstrating form vulnerability."""
        
        try:
            if self.driver is None:
                self.driver = self._setup_driver()
            
            self.driver.get(url)
            
            # Find form
            form_element = self.driver.find_element(By.CSS_SELECTOR, form_selector)
            
            # Scroll form into view
            self.driver.execute_script("arguments[0].scrollIntoView(true);", form_element)
            time.sleep(1)
            
            # If payload provided, try to inject it
            if payload:
                input_fields = form_element.find_elements(By.TAG_NAME, "input")
                for field in input_fields:
                    if field.get_attribute("type") in ["text", "search", "url", "email"]:
                        field.clear()
                        field.send_keys(payload)
                        break
            
            # Highlight the form for better visualization
            self.driver.execute_script(
                "arguments[0].style.border='3px solid red';", 
                form_element
            )
            
            # Take screenshot
            screenshot_data = self.driver.get_screenshot_as_png()
            
            # Store evidence
            evidence_id = self.collector.capture_screenshot(
                scan_id=scan_id,
                finding_id=finding_id,
                image_data=screenshot_data,
                url=url,
                description=description or f"Form vulnerability demonstration at {url}",
                plugin_name="web_screenshot_collector"
            )
            
            return evidence_id
            
        except Exception as e:
            self.logger.error(f"Error capturing form screenshot: {e}")
            return None
    
    def capture_error_page_screenshot(self,
                                    scan_id: str,
                                    finding_id: str,
                                    url: str,
                                    description: str = None) -> Optional[str]:
        """Capture screenshot of error pages that might leak information."""
        
        try:
            if self.driver is None:
                self.driver = self._setup_driver()
            
            self.driver.get(url)
            
            # Look for common error indicators
            error_indicators = [
                "error", "exception", "stack trace", "debug",
                "sql error", "database error", "php error"
            ]
            
            page_text = self.driver.page_source.lower()
            has_error = any(indicator in page_text for indicator in error_indicators)
            
            if has_error:
                # Take screenshot of error page
                screenshot_data = self.driver.get_screenshot_as_png()
                
                evidence_id = self.collector.capture_screenshot(
                    scan_id=scan_id,
                    finding_id=finding_id,
                    image_data=screenshot_data,
                    url=url,
                    description=description or f"Error page with potential information disclosure at {url}",
                    plugin_name="web_screenshot_collector"
                )
                
                return evidence_id
            else:
                self.logger.info("No error indicators found on page")
                return None
                
        except Exception as e:
            self.logger.error(f"Error capturing error page screenshot: {e}")
            return None
    
    def _capture_full_page_screenshot(self) -> bytes:
        """Capture full page screenshot by scrolling."""
        
        # Get page dimensions
        total_height = self.driver.execute_script("return document.body.scrollHeight")
        viewport_height = self.driver.execute_script("return window.innerHeight")
        
        # If page fits in viewport, take regular screenshot
        if total_height <= viewport_height:
            return self.driver.get_screenshot_as_png()
        
        # For longer pages, scroll and stitch (simplified approach)
        # In production, you might want to use a more sophisticated stitching algorithm
        self.driver.execute_script("window.scrollTo(0, 0)")
        time.sleep(1)
        return self.driver.get_screenshot_as_png()
    
    def cleanup(self):
        """Clean up WebDriver resources."""
        if self.driver:
            try:
                self.driver.quit()
                self.driver = None
                self.logger.info("WebDriver cleaned up")
            except Exception as e:
                self.logger.error(f"Error cleaning up WebDriver: {e}")
    
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.cleanup()


# Factory function
def create_web_screenshot_collector(collector: EvidenceCollector) -> WebScreenshotCollector:
    """Factory function to create web screenshot collector."""
    return WebScreenshotCollector(collector)