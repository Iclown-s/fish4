try:
	from dotenv import load_dotenv
except ImportError:
	def load_dotenv():
		pass

import os

load_dotenv()

BOT_TOKEN = os.getenv("BOT_TOKEN")
VT_API_KEY = os.getenv("VT_API_KEY")
GSB_API_KEY = os.getenv("GSB_API_KEY")