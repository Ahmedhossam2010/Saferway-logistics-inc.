/**
 * Saferway Logistics API
 * Truck Dispatching System Backend
 * 
 * Features:
 * - POST /api/load - Submit new load request
 * - GET /api/loads - Get all loads (admin only)
 * - PATCH /api/loads/:id - Update load status (admin only)
 * - Rate limiting
 * - CORS protection
 * - Input validation
 */

const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// ========================================
// MIDDLEWARE
// ========================================

// Security headers
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            scriptSrc: ["'self'"],
            imgSrc: ["'self'", "data:", "https:"],
        },
    },
}));

// CORS configuration
const allowedOrigins = process.env.ALLOWED_ORIGINS 
    ? process.env.ALLOWED_ORIGINS.split(',') 
    : ['http://localhost:5500', 'http://127.0.0.1:5500'];

app.use(cors({
    origin: function(origin, callback) {
        // Allow requests with no origin (mobile apps, curl, etc.)
        if (!origin) return callback(null, true);
        
        if (allowedOrigins.indexOf(origin) === -1) {
            const msg = 'The CORS policy for this site does not allow access from the specified Origin.';
            return callback(new Error(msg), false);
        }
        return callback(null, true);
    },
    methods: ['GET', 'POST', 'PATCH', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    credentials: true
}));

// Body parsing
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Rate limiting
const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // Limit each IP to 100 requests per windowMs
    message: {
        success: false,
        message: 'Too many requests from this IP, please try again later.'
    },
    standardHeaders: true,
    legacyHeaders: false,
});

const submitLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, // 1 hour
    max: 10, // Limit each IP to 10 submissions per hour
    message: {
        success: false,
        message: 'Too many submissions from this IP, please try again later.'
    },
    standardHeaders: true,
    legacyHeaders: false,
});

app.use('/api/', apiLimiter);

// ========================================
// DATABASE CONNECTION
// ========================================

const connectDB = async () => {
    try {
        const conn = await mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/saferway_logistics', {
            // These options are no longer needed in Mongoose 6+, but kept for clarity
            // useNewUrlParser: true,
            // useUnifiedTopology: true,
        });
        console.log(`MongoDB Connected: ${conn.connection.host}`);
    } catch (error) {
        console.error('MongoDB connection error:', error.message);
        process.exit(1);
    }
};

// ========================================
// MONGOOSE SCHEMAS
// ========================================

const loadSchema = new mongoose.Schema({
    name: {
        type: String,
        required: [true, 'Name is required'],
        trim: true,
        maxlength: [100, 'Name cannot exceed 100 characters']
    },
    company: {
        type: String,
        trim: true,
        maxlength: [100, 'Company name cannot exceed 100 characters'],
        default: ''
    },
    phone: {
        type: String,
        required: [true, 'Phone is required'],
        trim: true,
        maxlength: [20, 'Phone cannot exceed 20 characters']
    },
    email: {
        type: String,
        required: [true, 'Email is required'],
        trim: true,
        lowercase: true,
        maxlength: [100, 'Email cannot exceed 100 characters']
    },
    pickup_location: {
        type: String,
        required: [true, 'Pickup location is required'],
        trim: true,
        maxlength: [200, 'Location cannot exceed 200 characters']
    },
    delivery_location: {
        type: String,
        required: [true, 'Delivery location is required'],
        trim: true,
        maxlength: [200, 'Location cannot exceed 200 characters']
    },
    pickup_date: {
        type: Date,
        required: [true, 'Pickup date is required']
    },
    truck_type: {
        type: String,
        required: [true, 'Truck type is required'],
        enum: {
            values: ['dry_van', 'reefer', 'flatbed', 'power_only', 'box_truck'],
            message: 'Invalid truck type'
        }
    },
    weight: {
        type: Number,
        required: [true, 'Weight is required'],
        min: [1, 'Weight must be at least 1 lb'],
        max: [80000, 'Weight cannot exceed 80,000 lbs']
    },
    dimensions: {
        type: String,
        trim: true,
        maxlength: [100, 'Dimensions cannot exceed 100 characters'],
        default: ''
    },
    notes: {
        type: String,
        trim: true,
        maxlength: [1000, 'Notes cannot exceed 1000 characters'],
        default: ''
    },
    status: {
        type: String,
        enum: {
            values: ['Pending', 'Contacted', 'Quoted', 'Booked', 'Completed', 'Cancelled'],
            message: 'Invalid status'
        },
        default: 'Pending'
    },
    quoted_price: {
        type: Number,
        min: [0, 'Price cannot be negative'],
        default: null
    },
    internal_notes: {
        type: String,
        trim: true,
        maxlength: [2000, 'Internal notes cannot exceed 2000 characters'],
        default: ''
    },
    ip_address: {
        type: String,
        default: ''
    },
    user_agent: {
        type: String,
        default: ''
    }
}, {
    timestamps: true // Adds createdAt and updatedAt automatically
});

// Index for faster queries
loadSchema.index({ createdAt: -1 });
loadSchema.index({ status: 1 });
loadSchema.index({ email: 1 });

const Load = mongoose.model('Load', loadSchema);

// ========================================
// AUTHENTICATION MIDDLEWARE
// ========================================

const authenticateAdmin = (req, res, next) => {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({
            success: false,
            message: 'Access denied. No token provided.'
        });
    }
    
    const token = authHeader.substring(7);
    const adminToken = process.env.ADMIN_TOKEN || 'your-secure-admin-token-change-this';
    
    if (token !== adminToken) {
        return res.status(403).json({
            success: false,
            message: 'Access denied. Invalid token.'
        });
    }
    
    next();
};

// ========================================
// VALIDATION RULES
// ========================================

const loadValidationRules = [
    body('name')
        .trim()
        .notEmpty().withMessage('Full name is required')
        .isLength({ min: 2, max: 100 }).withMessage('Name must be 2-100 characters')
        .matches(/^[a-zA-Z\s'-]+$/).withMessage('Name contains invalid characters'),
    
    body('company')
        .optional()
        .trim()
        .isLength({ max: 100 }).withMessage('Company name too long'),
    
    body('phone')
        .trim()
        .notEmpty().withMessage('Phone is required')
        .custom((value) => {
            const cleaned = value.replace(/\D/g, '');
            if (cleaned.length !== 10) {
                throw new Error('Please enter a valid 10-digit US phone number');
            }
            return true;
        }),
    
    body('email')
        .trim()
        .notEmpty().withMessage('Email is required')
        .isEmail().withMessage('Please enter a valid email')
        .normalizeEmail()
        .isLength({ max: 100 }).withMessage('Email too long'),
    
    body('pickup_location')
        .trim()
        .notEmpty().withMessage('Pickup location is required')
        .isLength({ min: 3, max: 200 }).withMessage('Location must be 3-200 characters'),
    
    body('delivery_location')
        .trim()
        .notEmpty().withMessage('Delivery location is required')
        .isLength({ min: 3, max: 200 }).withMessage('Location must be 3-200 characters'),
    
    body('pickup_date')
        .notEmpty().withMessage('Pickup date is required')
        .isISO8601().withMessage('Invalid date format')
        .custom((value) => {
            const date = new Date(value);
            const today = new Date();
            today.setHours(0, 0, 0, 0);
            
            const maxDate = new Date();
            maxDate.setDate(maxDate.getDate() + 90);
            
            if (date < today) {
                throw new Error('Pickup date cannot be in the past');
            }
            if (date > maxDate) {
                throw new Error('Pickup date cannot be more than 90 days in advance');
            }
            return true;
        }),
    
    body('truck_type')
        .notEmpty().withMessage('Truck type is required')
        .isIn(['dry_van', 'reefer', 'flatbed', 'power_only', 'box_truck'])
        .withMessage('Invalid truck type'),
    
    body('weight')
        .notEmpty().withMessage('Weight is required')
        .isInt({ min: 1, max: 80000 }).withMessage('Weight must be 1-80,000 lbs'),
    
    body('dimensions')
        .optional()
        .trim()
        .isLength({ max: 100 }).withMessage('Dimensions too long'),
    
    body('notes')
        .optional()
        .trim()
        .isLength({ max: 1000 }).withMessage('Notes too long'),
];

const updateValidationRules = [
    body('status')
        .optional()
        .isIn(['Pending', 'Contacted', 'Quoted', 'Booked', 'Completed', 'Cancelled'])
        .withMessage('Invalid status'),
    
    body('quoted_price')
        .optional()
        .isFloat({ min: 0 }).withMessage('Price must be a positive number'),
    
    body('internal_notes')
        .optional()
        .trim()
        .isLength({ max: 2000 }).withMessage('Internal notes too long'),
];

// ========================================
// ROUTES
// ========================================

// Health check
app.get('/health', (req, res) => {
    res.json({
        success: true,
        message: 'Saferway Logistics API is running',
        timestamp: new Date().toISOString(),
        version: '1.0.0'
    });
});

// Submit new load request (PUBLIC)
app.post('/api/load', submitLimiter, loadValidationRules, async (req, res) => {
    try {
        // Check validation errors
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                success: false,
                message: 'Validation failed',
                errors: errors.array()
            });
        }
        
        // Create new load
        const loadData = {
            name: req.body.name,
            company: req.body.company || '',
            phone: req.body.phone,
            email: req.body.email,
            pickup_location: req.body.pickup_location,
            delivery_location: req.body.delivery_location,
            pickup_date: new Date(req.body.pickup_date),
            truck_type: req.body.truck_type,
            weight: parseInt(req.body.weight),
            dimensions: req.body.dimensions || '',
            notes: req.body.notes || '',
            ip_address: req.ip || req.connection.remoteAddress || '',
            user_agent: req.headers['user-agent'] || ''
        };
        
        const load = new Load(loadData);
        await load.save();
        
        console.log(`New load request submitted: ${load._id} from ${load.email}`);
        
        res.status(201).json({
            success: true,
            message: 'Load request submitted successfully',
            data: {
                id: load._id,
                status: load.status,
                created_at: load.createdAt
            }
        });
        
    } catch (error) {
        console.error('Error submitting load:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to submit load request. Please try again later.'
        });
    }
});

// Get all loads (ADMIN ONLY)
app.get('/api/loads', authenticateAdmin, async (req, res) => {
    try {
        const { status, limit = 100, page = 1, sort = '-createdAt' } = req.query;
        
        // Build query
        const query = {};
        if (status && ['Pending', 'Contacted', 'Quoted', 'Booked', 'Completed', 'Cancelled'].includes(status)) {
            query.status = status;
        }
        
        // Pagination
        const skip = (parseInt(page) - 1) * parseInt(limit);
        const limitNum = Math.min(parseInt(limit), 500); // Max 500 per request
        
        // Execute query
        const loads = await Load.find(query)
            .sort(sort)
            .skip(skip)
            .limit(limitNum)
            .lean();
        
        const total = await Load.countDocuments(query);
        
        res.json({
            success: true,
            data: loads,
            pagination: {
                total,
                page: parseInt(page),
                limit: limitNum,
                pages: Math.ceil(total / limitNum)
            }
        });
        
    } catch (error) {
        console.error('Error fetching loads:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch loads'
        });
    }
});

// Get single load by ID (ADMIN ONLY)
app.get('/api/loads/:id', authenticateAdmin, async (req, res) => {
    try {
        const load = await Load.findById(req.params.id).lean();
        
        if (!load) {
            return res.status(404).json({
                success: false,
                message: 'Load not found'
            });
        }
        
        res.json({
            success: true,
            data: load
        });
        
    } catch (error) {
        console.error('Error fetching load:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch load'
        });
    }
});

// Update load (ADMIN ONLY)
app.patch('/api/loads/:id', authenticateAdmin, updateValidationRules, async (req, res) => {
    try {
        // Check validation errors
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                success: false,
                message: 'Validation failed',
                errors: errors.array()
            });
        }
        
        const updateData = {};
        
        // Only allow specific fields to be updated
        if (req.body.status !== undefined) updateData.status = req.body.status;
        if (req.body.quoted_price !== undefined) updateData.quoted_price = req.body.quoted_price;
        if (req.body.internal_notes !== undefined) updateData.internal_notes = req.body.internal_notes;
        
        const load = await Load.findByIdAndUpdate(
            req.params.id,
            updateData,
            { new: true, runValidators: true }
        );
        
        if (!load) {
            return res.status(404).json({
                success: false,
                message: 'Load not found'
            });
        }
        
        console.log(`Load updated: ${load._id} - Status: ${load.status}`);
        
        res.json({
            success: true,
            message: 'Load updated successfully',
            data: load
        });
        
    } catch (error) {
        console.error('Error updating load:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to update load'
        });
    }
});

// Delete load (ADMIN ONLY - Soft delete not implemented, use with caution)
app.delete('/api/loads/:id', authenticateAdmin, async (req, res) => {
    try {
        const load = await Load.findByIdAndDelete(req.params.id);
        
        if (!load) {
            return res.status(404).json({
                success: false,
                message: 'Load not found'
            });
        }
        
        console.log(`Load deleted: ${load._id}`);
        
        res.json({
            success: true,
            message: 'Load deleted successfully'
        });
        
    } catch (error) {
        console.error('Error deleting load:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to delete load'
        });
    }
});

// Get statistics (ADMIN ONLY)
app.get('/api/stats', authenticateAdmin, async (req, res) => {
    try {
        const stats = await Load.aggregate([
            {
                $group: {
                    _id: '$status',
                    count: { $sum: 1 }
                }
            }
        ]);
        
        const totalLoads = await Load.countDocuments();
        
        const today = new Date();
        today.setHours(0, 0, 0, 0);
        const newToday = await Load.countDocuments({ createdAt: { $gte: today } });
        
        res.json({
            success: true,
            data: {
                total: totalLoads,
                new_today: newToday,
                by_status: stats.reduce((acc, curr) => {
                    acc[curr._id] = curr.count;
                    return acc;
                }, {})
            }
        });
        
    } catch (error) {
        console.error('Error fetching stats:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to fetch statistics'
        });
    }
});

// ========================================
// ERROR HANDLING
// ========================================

// 404 handler
app.use((req, res) => {
    res.status(404).json({
        success: false,
        message: 'Route not found'
    });
});

// Global error handler
app.use((err, req, res, next) => {
    console.error('Unhandled error:', err);
    
    res.status(err.status || 500).json({
        success: false,
        message: err.message || 'Internal server error'
    });
});

// ========================================
// START SERVER
// ========================================

connectDB().then(() => {
    app.listen(PORT, () => {
        console.log('='.repeat(50));
        console.log('Saferway Logistics API');
        console.log('='.repeat(50));
        console.log(`Server running on port ${PORT}`);
        console.log(`Environment: ${process.env.NODE_ENV || 'development'}`);
        console.log(`Health check: http://localhost:${PORT}/health`);
        console.log('='.repeat(50));
    });
});

// Handle unhandled promise rejections
process.on('unhandledRejection', (err) => {
    console.error('Unhandled Rejection:', err.message);
    // Close server & exit process
    process.exit(1);
});
